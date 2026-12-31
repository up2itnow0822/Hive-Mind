use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse};

const CORTEX_HTML: &str = include_str!("../ui_assets/index.html");
const CORTEX_CSS: &str = include_str!("../ui_assets/cortex.css");
const CORTEX_JS_PARTS: &[&str] = &[
    include_str!("../ui_assets/01-core.js"),
    include_str!("../ui_assets/02-graph-math.js"),
    include_str!("../ui_assets/03-graph-physics.js"),
    include_str!("../ui_assets/04-graph-render.js"),
    include_str!("../ui_assets/04b-graph-webgl.js"),
    include_str!("../ui_assets/05-graph-ui.js"),
    include_str!("../ui_assets/06-spatial-bases.js"),
    include_str!("../ui_assets/07-inbox-lab.js"),
    include_str!("../ui_assets/08-overview.js"),
    include_str!("../ui_assets/09-tabs-extra.js"),
    include_str!("../ui_assets/10-enterprise-boot.js"),
    include_str!("../ui_assets/11-self-improve-sota.js"),
];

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
    let js = CORTEX_JS_PARTS.join("\n");
    let body = CORTEX_HTML
        .replace("__CORTEX_CSS__", CORTEX_CSS)
        .replace("__CORTEX_JS__", &js)
        .replace("__HIVE_VERSION__", env!("CARGO_PKG_VERSION"));
    (headers, Html(body))
}
