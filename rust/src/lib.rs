#![forbid(unsafe_code)]

pub mod admin_api;
pub mod admin_ui;
pub mod config;
pub mod crypto;
pub mod db;
pub mod locks;
pub mod mailer;
pub mod ratelimit;
pub mod state;
pub mod sync_routes;
pub mod web_routes;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Router;

use crate::ratelimit::extract_client_ip;
use crate::state::{json_error, AppState};

pub const SYNC_PROTOCOL_VERSION: u32 = 1;
const WEB_FORM_MAX_BODY_BYTES: usize = 64 * 1024;

async fn ip_rate_limit_middleware(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer_addr = peer.map(|ConnectInfo(s)| s);
    let ip = extract_client_ip(
        peer_addr,
        req.headers(),
        state.config.server.trusted_proxy_hops,
    );
    if state.rate_limiter.allow_ip(ip) {
        return next.run(req).await;
    }

    let path = req.uri().path();
    let method = req.method().clone();
    let admin_base = admin_ui::admin_base_path(&state.config);
    let reg_path = &state.config.mode.register_path;
    let reg_base = web_routes::register_path_with_prefix(&state.config);

    if method == Method::POST {
        if path == "/admin" || path.starts_with("/admin/") {
            return admin_ui::admin_redirect(&format!("{}?e=rate", admin_base));
        }
        if path == format!("{}/email", reg_path)
            || path == format!("{}/redeem", reg_path)
            || path == format!("{}/pow", reg_path)
            || path == format!("{}/open", reg_path)
            || path == format!("{}/delete-request", reg_path)
        {
            return Redirect::to(&format!("{}?err=Rate+limit+exceeded", reg_base)).into_response();
        }
    }

    let is_html_ui = path == "/"
        || path == "/admin"
        || path == *reg_path
        || path == format!("{}/confirm", reg_path)
        || path == format!("{}/delete-confirm", reg_path);
    if is_html_ui {
        return web_routes::rate_limited_html_response(&state.config);
    }

    json_error(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "IP rate limit exceeded",
    )
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(sync_routes::sync_router(&state.config))
        .merge(web_routes::web_router(&state.config))
        .merge(admin_ui::admin_ui_router(&state.config))
        .merge(admin_api::admin_api_router())
        // Caps Axum FromRequest extractors (web_routes::Form) without restricting
        // sync_routes / admin_api streaming Body::to_bytes per-endpoint limits.
        .layer(DefaultBodyLimit::max(WEB_FORM_MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ip_rate_limit_middleware,
        ))
        .with_state(state)
}
