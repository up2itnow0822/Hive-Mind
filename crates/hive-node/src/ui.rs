use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse};

const CORTEX_HTML: &str = include_str!("../ui_assets/index.html");
const CORTEX_CSS: &str = include_str!("../ui_assets/cortex.css");
const CORTEX_JS: &str = include_str!("../ui_assets/cortex.js");

pub async fn visualizer_html() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    let body = CORTEX_HTML
        .replace("__CORTEX_CSS__", CORTEX_CSS)
        .replace("__CORTEX_JS__", CORTEX_JS)
        .replace("__HIVE_VERSION__", env!("CARGO_PKG_VERSION"));
    (headers, Html(body))
}
