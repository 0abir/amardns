// src/server/doh.rs
// Zero-GC, high-performance DNS-over-HTTPS (DoH) engine with Master Key & HMAC authentication,
// DNSSEC forwarding policy, Google Safe Browsing cloud threat intelligence, and host shielding.

use axum::http::Version;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::dns::dnssec::{DnssecStatus, assess_forwarded_dnssec};
use crate::dns::parser;
use crate::dns::parser::{
    build_blocked_response, build_servfail_response, build_sinkhole_response, parse_dns_query_opts,
};
use crate::security::auth::check_auth;
use crate::server::api::DnsQueryParam;
use crate::state::AppState;

pub fn create_doh_router(state: Arc<AppState>) -> Router {
    Router::new()
        // Mount all modular REST API routes (status, rules, system, AI)
        .merge(crate::server::api::api_routes())
        // DNS wire queries (Standard RFC 8484 endpoint)
        .route(
            "/dns-query",
            get(doh_get_handler)
                .post(doh_post_handler)
                .options(doh_options_handler)
                .layer(axum::extract::DefaultBodyLimit::max(usize::from(u16::MAX))),
        )
        // Root DoH fallback + Web Dashboard
        .route(
            "/",
            get(root_get_handler)
                .post(doh_post_handler)
                .options(doh_options_handler)
                .layer(axum::extract::DefaultBodyLimit::max(usize::from(u16::MAX))),
        )
        // DoH JSON API (RFC 8427) — browser-testable
        .route(
            "/resolve",
            get(doh_json_handler).options(doh_options_handler),
        )
        // Public SEO, Sitemap & Manifest routes
        .route("/robots.txt", get(robots_txt_handler))
        .route("/sitemap.xml", get(sitemap_xml_handler))
        .route("/manifest.json", get(manifest_json_handler))
        .route("/site.webmanifest", get(manifest_json_handler))
        // Public Documentation & Policy Pages
        .route("/help", get(help_page_handler))
        .route("/docs", get(help_page_handler))
        .route("/security", get(security_page_handler))
        .route("/privacy", get(privacy_page_handler))
        .route("/terms", get(terms_page_handler))
        .fallback(fallback_handler)
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            host_shield_middleware,
        ))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

fn documentation_host<'a>(uri: &'a axum::http::Uri, headers: &'a HeaderMap) -> &'a str {
    uri.authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .filter(|host| host.parse::<axum::http::uri::Authority>().is_ok())
        .unwrap_or("localhost")
}

pub async fn robots_txt_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let content = crate::ui::pages::render_robots_txt(host);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        content,
    )
        .into_response()
}

pub async fn sitemap_xml_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let content = crate::ui::pages::render_sitemap_xml(host);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        content,
    )
        .into_response()
}

pub async fn manifest_json_handler() -> Response {
    let content = crate::ui::pages::render_manifest_json();
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/manifest+json; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        content,
    )
        .into_response()
}

pub async fn help_page_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let fly_machine_id = std::env::var("FLY_MACHINE_ID")
        .or_else(|_| std::env::var("FLY_ALLOC_ID"))
        .unwrap_or_else(|_| "local".to_string());
    let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());
    let content = crate::ui::pages::render_help_page(host, &fly_region, &fly_machine_id);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        content,
    )
        .into_response()
}

pub async fn security_page_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let fly_machine_id = std::env::var("FLY_MACHINE_ID")
        .or_else(|_| std::env::var("FLY_ALLOC_ID"))
        .unwrap_or_else(|_| "local".to_string());
    let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());
    let content = crate::ui::pages::render_security_page(host, &fly_region, &fly_machine_id);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        content,
    )
        .into_response()
}

pub async fn privacy_page_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let fly_machine_id = std::env::var("FLY_MACHINE_ID")
        .or_else(|_| std::env::var("FLY_ALLOC_ID"))
        .unwrap_or_else(|_| "local".to_string());
    let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());
    let content = crate::ui::pages::render_privacy_page(host, &fly_region, &fly_machine_id);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        content,
    )
        .into_response()
}

pub async fn terms_page_handler(uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let host = documentation_host(&uri, &headers);
    let fly_machine_id = std::env::var("FLY_MACHINE_ID")
        .or_else(|_| std::env::var("FLY_ALLOC_ID"))
        .unwrap_or_else(|_| "local".to_string());
    let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());
    let content = crate::ui::pages::render_terms_page(host, &fly_region, &fly_machine_id);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        content,
    )
        .into_response()
}

pub async fn root_get_handler(
    version: Version,
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<DnsQueryParam>,
) -> Response {
    if params.dns.is_some() || params.name.is_some() {
        return doh_get_handler(
            version,
            State(state),
            ConnectInfo(addr),
            headers,
            Query(params),
        )
        .await;
    }
    if let Some(accept) = headers.get(header::ACCEPT).and_then(|h| h.to_str().ok()) {
        if accept.contains("application/dns-message") {
            return doh_get_handler(
                version,
                State(state),
                ConnectInfo(addr),
                headers,
                Query(params),
            )
            .await;
        }
    }
    crate::server::api::status::dashboard_handler(State(state), headers).await
}

pub async fn fallback_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    method: axum::http::Method,
) -> Response {
    let client_ip = state.config.forwarded_client_ip(&headers, addr);
    let path = uri.path();
    let accept_header = headers
        .get(header::ACCEPT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_html = accept_header.contains("text/html");

    let fly_machine_id = std::env::var("FLY_MACHINE_ID")
        .or_else(|_| std::env::var("FLY_ALLOC_ID"))
        .unwrap_or_else(|_| {
            std::fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "local".to_string())
        });
    let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());

    if is_html {
        let html = crate::ui::error::render_404(
            path,
            &client_ip.to_string(),
            &fly_region,
            &fly_machine_id,
        );
        (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": "Not Found: The requested endpoint does not exist on this edge DNS node",
                "status": 404,
                "path": path,
                "method": method.as_str(),
                "region": fly_region,
                "node": fly_machine_id
            })),
        )
            .into_response()
    }
}

async fn host_shield_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    // Exempt internal cluster sync and health checks from host shielding.
    if path.starts_with("/internal/") || path == "/health" {
        return next.run(req).await;
    }

    let host_opt = req
        .uri()
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok())
        });
    if !state.config.is_host_allowed(host_opt) {
        let accept_header = headers
            .get(header::ACCEPT)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        if accept_header.contains("text/html") {
            let fly_machine_id = std::env::var("FLY_MACHINE_ID")
                .or_else(|_| std::env::var("FLY_ALLOC_ID"))
                .unwrap_or_else(|_| "local".to_string());
            let fly_region = std::env::var("FLY_REGION").unwrap_or_else(|_| "sin".to_string());
            let html =
                crate::ui::error::render_403(path, "shielded-host", &fly_region, &fly_machine_id);
            return (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response();
        } else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Host access prohibited by shield policy",
                    "status": 404
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

pub async fn doh_options_handler() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (
                header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, OPTIONS, HEAD",
            ),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, Accept, X-Device-Id, X-Client-Id, Authorization",
            ),
            (header::ACCESS_CONTROL_MAX_AGE, "86400"),
        ],
    )
        .into_response()
}

pub async fn security_headers_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path().to_string();
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::X_XSS_PROTECTION,
        header::HeaderValue::from_static("1; mode=block"),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        header::HeaderName::from_static("x-dns-prefetch-control"),
        header::HeaderValue::from_static("off"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );

    // RFC 8484 DoH CORS: allow wildcard CORS strictly for DNS resolution endpoints (/dns-query, /),
    // NEVER expose administrative or control APIs (/api/*, /internal/*) to wildcard origins.
    if matches!(path.as_str(), "/dns-query" | "/resolve")
        || (path == "/"
            && headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/dns-")))
    {
        headers.append(header::VARY, header::HeaderValue::from_static("Accept"));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::HeaderValue::from_static("*"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::HeaderValue::from_static("GET, POST, OPTIONS, HEAD"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::HeaderValue::from_static(
                "Content-Type, Accept, X-Device-Id, X-Client-Id, Authorization",
            ),
        );
    }

    response
}

// ── DNS Query Handlers (DoH) ────────────────────────────────────────────────

fn request_device<'a>(params: &'a DnsQueryParam, headers: &'a HeaderMap) -> Option<&'a str> {
    params
        .device
        .as_deref()
        .or(params.client.as_deref())
        .or_else(|| headers.get("x-device-id").and_then(|v| v.to_str().ok()))
        .or_else(|| headers.get("x-client-id").and_then(|v| v.to_str().ok()))
        .and_then(crate::security::rate_limit::device_label)
}

fn admit_query(
    state: &AppState,
    ip: IpAddr,
    device: Option<&str>,
    params: &DnsQueryParam,
    headers: &HeaderMap,
    path: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if !state.check_rate_limit(ip, device) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded"));
    }
    if state.is_private_mode.load(Ordering::Relaxed)
        && !check_auth(
            state,
            params.key.as_deref().or(params.token.as_deref()),
            headers,
            path,
        )
        .is_view_or_admin()
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Private DNS mode requires authentication",
        ));
    }
    Ok(())
}

pub async fn doh_post_handler(
    version: Version,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(params): Query<DnsQueryParam>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state.config.forwarded_client_ip(&headers, peer);
    let device = request_device(&params, &headers);
    if let Err(error) = admit_query(&state, ip, device, &params, &headers, "/dns-query") {
        return error.into_response();
    }
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|mime| {
            mime.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/dns-message"))
        })
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected application/dns-message",
        )
            .into_response();
    }
    if !(12..=65535).contains(&body.len()) {
        return (StatusCode::BAD_REQUEST, "Invalid DNS message length").into_response();
    }
    let proto = if version == Version::HTTP_3 {
        "DoH3 (POST)"
    } else {
        "DoH (POST)"
    };
    process_dns_query(state, &body, ip, device, proto).await
}

pub async fn doh_get_handler(
    version: Version,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<DnsQueryParam>,
) -> Response {
    let ip = state.config.forwarded_client_ip(&headers, peer);
    let device = request_device(&params, &headers);
    if let Err(error) = admit_query(&state, ip, device, &params, &headers, "/dns-query") {
        return error.into_response();
    }
    let proto = if version == Version::HTTP_3 {
        "DoH3 (GET)"
    } else {
        "DoH (GET)"
    };
    if let Some(encoded) = &params.dns {
        return match crate::server::base64::b64url_decode(encoded) {
            Ok(wire) if (12..=65535).contains(&wire.len()) => {
                process_dns_query(state, &wire, ip, device, proto).await
            }
            _ => (StatusCode::BAD_REQUEST, "Invalid base64url DNS message").into_response(),
        };
    }
    let as_json = !headers
        .get(header::ACCEPT)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|value| value.contains("application/dns-message"));
    resolve_name(state, &params, ip, device, proto, as_json).await
}

pub async fn doh_json_handler(
    version: Version,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<DnsQueryParam>,
) -> Response {
    let ip = state.config.forwarded_client_ip(&headers, peer);
    let device = request_device(&params, &headers);
    if let Err(error) = admit_query(&state, ip, device, &params, &headers, "/resolve") {
        return error.into_response();
    }
    let proto = if version == Version::HTTP_3 {
        "DoH3 (JSON)"
    } else {
        "DoH (JSON)"
    };
    resolve_name(state, &params, ip, device, proto, true).await
}

async fn resolve_name(
    state: Arc<AppState>,
    params: &DnsQueryParam,
    ip: IpAddr,
    device: Option<&str>,
    proto: &str,
    as_json: bool,
) -> Response {
    let name = params.name.as_deref().unwrap_or("").trim();
    let kind = params.qtype.as_deref().unwrap_or("A").trim();
    let qtype = match kind.to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "HINFO" => 13,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "NAPTR" => 35,
        "DS" => 43,
        "SSHFP" => 44,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "NSEC3" => 50,
        "TLSA" => 52,
        "SVCB" => 64,
        "HTTPS" => 65,
        "ANY" => 255,
        "CAA" => 257,
        value => match value.strip_prefix("TYPE").unwrap_or(value).parse::<u16>() {
            Ok(n) => n,
            Err(_) => return (StatusCode::BAD_REQUEST, "Invalid DNS record type").into_response(),
        },
    };
    let Some(mut query) = parser::try_build_query_wire(name, qtype) else {
        return (StatusCode::BAD_REQUEST, "Invalid DNS name").into_response();
    };
    if params.cd == Some(true) {
        query[3] |= 0x10;
    }
    if params.do_bit == Some(true) {
        query = parser::ensure_edns0_do_bit(&query);
    }
    if !as_json {
        return process_dns_query(state, &query, ip, device, proto).await;
    }
    let private = state.is_private_mode.load(Ordering::Relaxed);
    let (wire, cache, verdict, reason) =
        process_dns_wire_packet_full(state, &query, ip, device, proto).await;
    let flags = wire.get(2..4).unwrap_or(&[0, 0]);
    let (status, answers) = parser::parse_answers_for_doh_json(&wire, name);
    let dnssec = assess_forwarded_dnssec(&wire, None);
    let fqdn = if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    };
    let json = serde_json::json!({
        "Status": status, "TC": flags[0] & 2 != 0, "RD": flags[0] & 1 != 0,
        "RA": flags[1] & 128 != 0, "AD": flags[1] & 32 != 0, "CD": flags[1] & 16 != 0,
        "Question": [{"name": fqdn, "type": qtype}], "Answer": answers,
        "dnssec": verdict, "dnssecAlg": dnssec.algorithm, "dnssecKeyTag": dnssec.key_tag,
        "Comment": reason.unwrap_or(cache)
    });
    let mut response = Json(json).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/dns-json"),
    );
    response
        .headers_mut()
        .insert("x-cache", header::HeaderValue::from_static(cache));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, http_cache_control(private, &wire));
    response
}

fn http_cache_control(private: bool, wire: &[u8]) -> header::HeaderValue {
    if private {
        header::HeaderValue::from_static("private, no-store")
    } else {
        let ttl = parser::response_cache_ttl(wire).unwrap_or(0).min(3600);
        header::HeaderValue::from_str(&format!("public, max-age={ttl}")).expect("numeric TTL")
    }
}

pub async fn process_dns_query(
    state: Arc<AppState>,
    query_wire: &[u8],
    client_ip: IpAddr,
    dev_tag: Option<&str>,
    proto: &str,
) -> Response {
    let private = state.is_private_mode.load(Ordering::Relaxed);
    let (resp_bytes, cache_status, dnssec_status, block_reason) =
        process_dns_wire_packet_full(state, query_wire, client_ip, dev_tag, proto).await;

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(
            header::CACHE_CONTROL,
            http_cache_control(private, &resp_bytes),
        )
        .header("x-cache", cache_status)
        .header("x-dnssec", dnssec_status);

    if let Some(reason) = block_reason {
        builder = builder.header("x-block-reason", reason);
    }

    builder
        .body(Bytes::from(resp_bytes).into())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Unified DNS wire processing pipeline used across all protocols (DoH, DoT, Plain).
/// Returns raw response wire bytes.
pub async fn process_dns_wire_packet(
    state: Arc<AppState>,
    query_wire: &[u8],
    client_ip: IpAddr,
    dev_tag: Option<&str>,
    proto: &str,
) -> Vec<u8> {
    if state.is_private_mode.load(Ordering::Relaxed) {
        return crate::dns::parser::build_refused_response(query_wire);
    }
    let (resp, _, _, _) =
        process_dns_wire_packet_full(state, query_wire, client_ip, dev_tag, proto).await;
    resp
}

fn echo_question(wire: &mut [u8], query: &[u8], question_len: usize) {
    let Some(id) = wire.get_mut(..2) else { return };
    id.copy_from_slice(&query[..2]);
    if let (Some(output), Some(input)) = (
        wire.get_mut(12..12 + question_len),
        query.get(12..12 + question_len),
    ) && output.eq_ignore_ascii_case(input)
    {
        output.copy_from_slice(input);
    }
}

async fn cache_upstream_response(
    state: &AppState,
    name: &str,
    qtype: u16,
    profile: u32,
    wire: &[u8],
) {
    let Some(ttl) = parser::response_cache_ttl(wire) else {
        return;
    };
    if ttl == 0 {
        return;
    }
    state.ttl_learner.observe(name, ttl);
    let (learned, grace) = state.ttl_learner.smart_ttl_and_grace(name, ttl);
    let is_negative = wire[3] & 15 == 3 || wire[6..8] == [0, 0];
    let grace = if is_negative { 0 } else { grace };
    let allow_private = !state.blocking_enabled.load(Ordering::Relaxed) || state.is_bypassed(name);
    state
        .cache
        .insert_variant(
            (name, qtype, profile),
            wire.to_vec(),
            ttl.min(learned),
            grace,
            allow_private,
        )
        .await;
}

fn schedule_prefetch(state: &Arc<AppState>, name: &str, query: Vec<u8>) {
    let Ok(permit) = state.prefetch_semaphore.clone().try_acquire_owned() else {
        return;
    };
    let Some(refresh) = state.cache.begin_refresh(name, 1) else {
        return;
    };
    let state = state.clone();
    let name = name.to_owned();
    tokio::spawn(async move {
        let (_permit, _refresh) = (permit, refresh);
        {
            state
                .metrics
                .prefetch_triggers
                .fetch_add(1, Ordering::Relaxed);
            state
                .brain
                .prefetch_triggers
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some((mut wire, _)) = state.upstreams.resolve(&query).await {
            // Let the foreground path classify low-TTL answers under its full threat policy.
            if state.ttl_guard_enabled.load(Ordering::Relaxed)
                && parser::extract_min_ttl(&wire).is_some_and(|ttl| ttl <= 5)
            {
                return;
            }
            if let Some(ttl) = parser::extract_soa_minimum_ttl(&wire) {
                crate::dns::cache::DnsCache::cap_response_ttl(&mut wire, ttl);
            }
            cache_upstream_response(&state, &name, 1, 0, &wire).await;
        }
    });
}

async fn record_allowed_resolution(
    state: &Arc<AppState>,
    ip: IpAddr,
    name: &str,
    rcode: u16,
    shared: bool,
) {
    if rcode != 0 {
        return;
    }
    state.record_heatmap(name);
    if shared {
        state.brain.record_client_sequence(ip, name);
        for name in state.brain.get_prefetch_candidates(name) {
            if !state.is_domain_blocked(&name)
                && !state.cache.has_fresh_answer(&name, 1).await
                && let Some(wire) = parser::try_build_query_wire(&name, 1)
            {
                schedule_prefetch(state, &name, wire);
            }
        }
    }
}

async fn resolve_upstream(state: &AppState, wire: &[u8]) -> Option<(Vec<u8>, String)> {
    if let Some(reply) = state.upstreams.resolve(wire).await {
        return Some(reply);
    }
    let reply = state.upstreams.resolve_race(wire).await?;
    state.metrics.race_wins.fetch_add(1, Ordering::Relaxed);
    Some(reply)
}

/// Unified core DNS wire processing with complete metadata.
pub async fn process_dns_wire_packet_full(
    state: Arc<AppState>,
    query_wire: &[u8],
    client_ip: IpAddr,
    dev_tag: Option<&str>,
    proto: &str,
) -> (Vec<u8>, &'static str, String, Option<&'static str>) {
    let query_start = std::time::Instant::now();
    let client_ip = client_ip.to_canonical();
    let dev_tag = dev_tag.and_then(crate::security::rate_limit::device_label);
    let client_str = client_ip.to_string();
    let log_id = dev_tag.unwrap_or(&client_str);
    let proto_metric = if proto.contains("DoT") || proto.eq_ignore_ascii_case("dot") {
        "dot"
    } else if proto.contains("DoQ") || proto.eq_ignore_ascii_case("doq") {
        "doq"
    } else if proto.contains("DoH3") || proto.eq_ignore_ascii_case("doh3") {
        "doh3"
    } else if proto.contains("Plain") || proto.eq_ignore_ascii_case("plain") {
        "plain"
    } else {
        "doh"
    };
    state
        .metrics
        .record_client_query(&client_str, dev_tag, proto_metric);

    let parsed = match parse_dns_query_opts(query_wire, state.config.rfc1035_8bit_labels) {
        Some(p) => p,
        None => {
            state.metrics.record_latency(query_start.elapsed());
            return (
                build_servfail_response(query_wire),
                "MALFORMED",
                "INSECURE".to_string(),
                None,
            );
        }
    };

    // RFC 1035 §4.1.1 / RFC 6895: Silently ignore unsolicited responses to prevent reflection loops
    if (parsed.flags & 0x8000) != 0 {
        state.metrics.record_latency(query_start.elapsed());
        return (
            Vec::new(),
            "UNSOLICITED_RESPONSE",
            "INSECURE".to_string(),
            None,
        );
    }

    // RFC 1035 §4.1.1: Unsupported OPCODES (IQUERY, STATUS, NOTIFY, UPDATE) must return NOTIMP (RCODE 4).
    let opcode = (parsed.flags >> 11) & 0x0F;
    if opcode != 0 {
        let mut notimp = build_servfail_response(query_wire);
        notimp[3] = (notimp[3] & 0xF0) | 0x04; // RCODE = 4 (NOTIMP)
        state.metrics.record_latency(query_start.elapsed());
        return (notimp, "NOT_IMPLEMENTED", "INSECURE".to_string(), None);
    }

    let q = match parsed.question {
        Some(q) => q,
        None => {
            state.metrics.record_latency(query_start.elapsed());
            return (
                build_servfail_response(query_wire),
                "NO_QUESTION",
                "INSECURE".to_string(),
                None,
            );
        }
    };

    // RFC 5936 §2.2: Refuse zone transfer queries (AXFR = 252, IXFR = 251)
    if q.qtype == 252 || q.qtype == 251 {
        let mut refused = build_servfail_response(query_wire);
        refused[3] = (refused[3] & 0xF0) | 0x05; // RCODE = 5 (REFUSED)
        state.metrics.record_latency(query_start.elapsed());
        return (
            refused,
            "ZONE_TRANSFER_REFUSED",
            "INSECURE".to_string(),
            None,
        );
    }

    if let Some(flag) = state.fingerprint.record_query(client_ip, &q.name) {
        if flag == "QUERY_STRESS" || flag == "DNS_SCAN" {
            state.metrics.burst_events.fetch_add(1, Ordering::Relaxed);
        }
        state.log_action("rogue_client_detected", &format!("{}: {}", client_ip, flag));
        state.log_anomaly("rogue_client_scanner", &format!("{}: {}", client_ip, flag));
    }

    // Feature 5: Canary Domain Detection
    {
        let q_clean = q.name.trim_end_matches('.').to_ascii_lowercase();
        if q_clean == state.canary_domain {
            state.canary_hits.fetch_add(1, Ordering::Relaxed);
            state.log_action(
                "canary_query",
                &format!("Canary domain queried by {}", client_ip),
            );
            let mut nxdomain = build_blocked_response(query_wire, true);
            parser::append_ede_if_edns(&mut nxdomain, query_wire, 15, "CANARY");
            state.metrics.record_latency(query_start.elapsed());
            return (nxdomain, "CANARY", "INSECURE".to_string(), None);
        }
    }

    // 0. Local Threat, Blocklist & Whitelist Policy Check
    let (is_blocked, _is_nxdomain, reason) = state.check_domain(&q.name);
    if is_blocked {
        state.fingerprint.record_response(client_ip, 0);
        state.fingerprint.flag_client(client_ip, reason, &q.name);
        state.metrics.rep_blocks.fetch_add(1, Ordering::Relaxed);
        state.wal.append_threat_event(&q.name, reason, log_id);
        state
            .wal
            .append_query(&q.name, q.qtype, log_id, 0, 0, "BLOCKED");
        state.log_query_dnssec(
            &q.name, q.qtype, log_id, proto, "BLOCKED", 0, 0, reason, "Filter", "INSECURE", None,
            None, false,
        );
        let mut resp_bytes = build_sinkhole_response(query_wire);
        crate::dns::parser::append_ede_if_edns(&mut resp_bytes, query_wire, 15, reason);
        state.metrics.record_latency(query_start.elapsed());
        return (resp_bytes, "BLOCKED", "INSECURE".to_string(), Some(reason));
    }

    if state.metrics.detect_swarm(&q.name, &client_str) {
        state.metrics.swarm_alarms.fetch_add(1, Ordering::Relaxed);
        state.log_anomaly("swarm_flood", &format!("Swarm burst: {}", q.name));
    }
    let is_bypassed = state.is_bypassed(&q.name);
    if state.blocking_enabled.load(Ordering::Relaxed)
        && !is_bypassed
        && !state.is_exempt(&q.name)
        && state.cache.get_negative(&q.name, q.qtype).await
    {
        state.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
        let (feats, ent) = state.brain.extract_features(&q.name);
        state.brain.record_decision(
            &q.name,
            ent,
            0.96,
            feats,
            "AEROCACHE_DROP",
            "THREAT_CACHE",
            "Preemptively dropped in 0ms from RAM; saved upstream DNS roundtrip and CPU cycles",
        );
        let mut resp_bytes = build_sinkhole_response(query_wire);
        crate::dns::parser::append_ede_if_edns(&mut resp_bytes, query_wire, 15, "THREAT_CACHE");
        state
            .wal
            .append_query(&q.name, q.qtype, log_id, 0, 0, "NEG_HIT");
        state.log_query_dnssec(
            &q.name,
            q.qtype,
            log_id,
            proto,
            "NEG_HIT",
            0,
            0,
            "THREAT_CACHE",
            "AeroCache",
            "INSECURE",
            None,
            None,
            false,
        );
        state.metrics.record_latency(query_start.elapsed());
        return (
            resp_bytes,
            "NEG_HIT",
            "INSECURE".to_string(),
            Some("THREAT_CACHE"),
        );
    }

    // 2. Google Safe Browsing Cloud Threat Check
    if state.blocking_enabled.load(Ordering::Relaxed) && !is_bypassed && !state.is_exempt(&q.name) {
        if let Some(threat_type) = state.safe_browsing.check_domain(&q.name).await {
            state.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            state.metrics.gsb_blocks.fetch_add(1, Ordering::Relaxed);
            state.metrics.dcc_hits.fetch_add(1, Ordering::Relaxed);
            state.fingerprint.record_response(client_ip, 0);
            state
                .fingerprint
                .flag_client(client_ip, "GSB_THREAT", &q.name);
            state.log_action("gsb_block", &format!("{} [{}]", q.name, threat_type));
            state.record_detected_block(&q.name, "GSB");
            state.wal.append_threat_event(&q.name, "GSB", log_id);
            state
                .wal
                .append_query(&q.name, q.qtype, log_id, 0, 0, "GSB_BLOCK");
            state.log_query_dnssec(
                &q.name,
                q.qtype,
                log_id,
                proto,
                "GSB_BLOCK",
                0,
                0,
                "GSB",
                "Google",
                "INSECURE",
                None,
                None,
                false,
            );
            state.cache.insert_negative(&q.name, q.qtype, 120).await;
            let mut resp_bytes = build_sinkhole_response(query_wire);
            parser::append_ede_if_edns(&mut resp_bytes, query_wire, 15, "GSB");
            state.metrics.record_latency(query_start.elapsed());
            return (resp_bytes, "BLOCKED", "INSECURE".to_string(), Some("GSB"));
        }
    }

    // Discovery of Designated Resolvers (DDR - RFC 9462)
    if let Some(ddr_resp) = crate::dns::parser::build_ddr_response(query_wire) {
        state
            .wal
            .append_query(&q.name, q.qtype, log_id, 0, 0, "DDR_NODATA");
        state.log_query_dnssec(
            &q.name,
            q.qtype,
            log_id,
            proto,
            "RESOLVED",
            0,
            0,
            "ddr_discovery",
            "AmarDNS",
            "INSECURE",
            None,
            None,
            false,
        );
        state.metrics.record_latency(query_start.elapsed());
        return (ddr_resp, "DDR", "INSECURE".to_string(), None);
    }

    // RFC 8482: Return minimal HINFO for ANY (QTYPE=255) queries
    if q.qtype == 255 {
        if let Some(any_resp) = crate::dns::parser::build_any_minimal_response(query_wire) {
            state
                .wal
                .append_query(&q.name, q.qtype, log_id, 0, 0, "ANY_HINFO");
            state.metrics.record_latency(query_start.elapsed());
            return (any_resp, "ANY_HINFO", "INSECURE".to_string(), None);
        }
    }

    let profile = parser::recursive_cache_profile(query_wire, &q, parsed.flags);
    let start_upstream = std::time::Instant::now();
    let mut refreshed = None;
    if let Some(profile) = profile {
        use crate::dns::cache::CacheLookupResult;
        let hit = match state
            .cache
            .get_variant(&q.name, q.qtype, parsed.tx_id, profile)
            .await
        {
            CacheLookupResult::Fresh(wire) => Some((wire, false)),
            CacheLookupResult::Stale(wire) => {
                // Attempt live resolution before serving expired data (RFC 8767).
                refreshed = resolve_upstream(&state, query_wire).await;
                refreshed.is_none().then_some((wire, true))
            }
            CacheLookupResult::Miss => None,
        };
        if let Some((mut wire, stale)) = hit {
            if state.blocking_enabled.load(Ordering::Relaxed)
                && !is_bypassed
                && !parser::is_rebind_exempt_domain(&q.name)
                && parser::extract_rebind_ip(&wire).is_some()
            {
                state.cache.invalidate(&q.name, q.qtype).await;
                state.metrics.rebind_blocks.fetch_add(1, Ordering::Relaxed);
                state.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
                state.record_detected_block(&q.name, "REBIND");
                state
                    .wal
                    .append_query(&q.name, q.qtype, log_id, 3, 0, "REBIND_BLOCK");
                let mut blocked = build_blocked_response(query_wire, true);
                parser::append_ede_if_edns(&mut blocked, query_wire, 15, "REBIND");
                state.metrics.record_latency(query_start.elapsed());
                return (blocked, "BLOCKED", "INSECURE".into(), Some("REBIND"));
            }
            if stale {
                state.metrics.swr_serves.fetch_add(1, Ordering::Relaxed);
            }
            let label = if stale { "STALE_HIT" } else { "HIT" };
            let rcode = u16::from(wire[3] & 15);
            record_allowed_resolution(&state, client_ip, &q.name, rcode, true).await;
            state.fingerprint.record_response(client_ip, rcode);
            state
                .wal
                .append_query(&q.name, q.qtype, log_id, rcode, 0, label);
            state.ttl_learner.record_hit(&q.name);
            state.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
            let details = assess_forwarded_dnssec(&wire, None);
            state.metrics.record_dnssec(&details);
            let status = details.status.to_string();
            state.log_query_dnssec(
                &q.name,
                q.qtype,
                log_id,
                proto,
                label,
                rcode,
                0,
                "none",
                "AeroCache",
                &status,
                details.algorithm.as_deref(),
                details.key_tag,
                details.authenticated_data,
            );
            echo_question(&mut wire, query_wire, parsed.question_bytes_len);
            state.metrics.record_latency(query_start.elapsed());
            return (wire, label, status, None);
        }
    }
    state.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);

    let resolve_result = match refreshed {
        Some(reply) => Some(reply),
        None => resolve_upstream(&state, query_wire).await,
    };

    if let Some((mut upstream_resp, upstream_name)) = resolve_result {
        let lat = start_upstream.elapsed().as_millis() as u32;
        let rcode = if upstream_resp.len() >= 4 {
            (upstream_resp[3] & 0x0F) as u16
        } else {
            0
        };
        if let Some(flag) = state.fingerprint.record_response(client_ip, rcode) {
            if flag == "NX_SCANNER" {
                state.metrics.nx_alarms.fetch_add(1, Ordering::Relaxed);
            }
            state.log_action("rogue_client_detected", &format!("{}: {}", client_ip, flag));
        }

        // Feature 4: Record passive DNS timeline
        {
            let ips = crate::dns::parser::extract_a_records(&upstream_resp);
            if !ips.is_empty() {
                if let Some(drift) = state.passive_dns.record(&q.name, &ips) {
                    state.metrics.answer_drifts.fetch_add(1, Ordering::Relaxed);
                    // Reputable, CDN, Anycast, and common whitelisted domains legitimately rotate IPs
                    // across round-robin edge nodes on every query. Only log an anomaly if the domain
                    // is NOT exempt/whitelisted to avoid flooding logs with benign CDN load-balancing.
                    if !state.is_exempt(&q.name) {
                        state.log_anomaly(
                            "passive_dns_drift",
                            &format!(
                                "IP change detected for {}: {:?} -> {:?}",
                                q.name, drift, ips
                            ),
                        );
                    }
                }
            }
        }

        // NX alarm detection
        if rcode == 3 && state.metrics.detect_nx_burst(&client_ip.to_string()) {
            state.metrics.nx_alarms.fetch_add(1, Ordering::Relaxed);
            state.log_anomaly(
                "nx_alarm",
                &format!(
                    "NX domain burst detected from client {} — possible DGA/C2 scanner",
                    client_ip
                ),
            );
        }

        // Feature 6: TTL Manipulation Guard
        if state.ttl_guard_enabled.load(Ordering::Relaxed)
            && state.blocking_enabled.load(Ordering::Relaxed)
            && !is_bypassed
            && !state.is_exempt(&q.name)
            && rcode == 0
        {
            if let Some(min_ttl) = crate::dns::parser::extract_min_ttl(&upstream_resp) {
                let is_dga_suspect = crate::security::heuristics::is_dga_threat(&q.name);
                let (ai_score, _) = state.brain.evaluate_internal(&q.name);
                let learned_ttl = state.ttl_learner.smart_ttl(&q.name, 300);
                let is_fast_flux = min_ttl <= 5
                    && (is_dga_suspect
                        || ai_score > 0.50
                        || (learned_ttl >= 60 && ai_score > 0.35));

                if is_fast_flux {
                    state
                        .metrics
                        .ttl_guard_blocks
                        .fetch_add(1, Ordering::Relaxed);
                    state.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
                    state.metrics.dcc_hits.fetch_add(1, Ordering::Relaxed);
                    state.log_action(
                        "ttl_guard_block",
                        &format!(
                            "{} TTL={}s (fast-flux/DGA confirmed, AI={:.2})",
                            q.name, min_ttl, ai_score
                        ),
                    );
                    state.log_anomaly("ttl_manipulation_guard", &format!(
                        "Fast-flux botnet blocked: low TTL {}s + DGA/AI pattern (AI={:.2}) on {}", min_ttl, ai_score, q.name
                    ));
                    state
                        .wal
                        .append_query(&q.name, q.qtype, log_id, 0, lat, "TTL_GUARD_BLOCK");
                    state.log_query_dnssec(
                        &q.name,
                        q.qtype,
                        log_id,
                        proto,
                        "TTL_GUARD_BLOCK",
                        0,
                        lat,
                        "TTL_GUARD",
                        "TTLGuard",
                        "INSECURE",
                        None,
                        None,
                        false,
                    );
                    state.record_detected_block(&q.name, "TTL_GUARD");
                    state.cache.insert_negative(&q.name, q.qtype, 30).await;
                    let mut blocked = build_sinkhole_response(query_wire);
                    parser::append_ede_if_edns(&mut blocked, query_wire, 15, "TTL_GUARD");
                    state.metrics.record_latency(query_start.elapsed());
                    return (
                        blocked,
                        "BLOCKED",
                        "INSECURE".to_string(),
                        Some("TTL_GUARD"),
                    );
                }

                if min_ttl > 86400 {
                    crate::dns::cache::DnsCache::cap_response_ttl(&mut upstream_resp, 86400);
                }
            }
        }

        // DNS Rebinding Protection
        if state.blocking_enabled.load(Ordering::Relaxed)
            && !is_bypassed
            && !crate::dns::parser::is_rebind_exempt_domain(&q.name)
        {
            if let Some(rebind_ip) = crate::dns::parser::extract_rebind_ip(&upstream_resp) {
                state.metrics.rebind_blocks.fetch_add(1, Ordering::Relaxed);
                state.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
                state.fingerprint.record_response(client_ip, 3);
                state
                    .fingerprint
                    .flag_client(client_ip, "REBIND_ATTACK", &q.name);
                state.log_action("rebind_block", &format!("{} -> {}", q.name, rebind_ip));
                state.log_anomaly(
                    "dns_rebind_attack",
                    &format!("Private IP leak blocked: {} -> {}", q.name, rebind_ip),
                );
                state.record_detected_block(&q.name, "REBIND");
                state.wal.append_threat_event(&q.name, "REBIND", log_id);
                state
                    .wal
                    .append_query(&q.name, q.qtype, log_id, 3, lat, "REBIND_BLOCK");
                state.log_query_dnssec(
                    &q.name,
                    q.qtype,
                    log_id,
                    proto,
                    "REBIND_BLOCK",
                    3,
                    lat,
                    "REBIND",
                    "RebindGuard",
                    "INSECURE",
                    None,
                    None,
                    false,
                );
                let mut blocked = build_blocked_response(query_wire, true);
                parser::append_ede_if_edns(&mut blocked, query_wire, 15, "REBIND");
                state.metrics.record_latency(query_start.elapsed());
                return (blocked, "BLOCKED", "INSECURE".to_string(), Some("REBIND"));
            }
        }

        // Cryptographic DNSSEC Validation (RFC 4034, RFC 4035, RFC 6605, RFC 8080)
        let dnssec_res = assess_forwarded_dnssec(&upstream_resp, None);
        state.metrics.record_dnssec(&dnssec_res);
        let dnssec_str = dnssec_res.status.to_string();
        let dnssec_alg_str = dnssec_res.algorithm.as_deref();
        let dnssec_tag = dnssec_res.key_tag;
        let is_ad = dnssec_res.authenticated_data;

        // Set Authenticated Data (AD) bit in response header if secure
        if !is_ad {
            upstream_resp[3] &= !0x20;
        }
        if let Some(lifetime) = dnssec_res.signature_ttl {
            crate::dns::cache::DnsCache::cap_response_ttl(&mut upstream_resp, lifetime);
        }

        if dnssec_res.status == crate::dns::dnssec::DnssecStatus::Bogus {
            let is_cd = (parsed.flags & 0x0010) != 0;
            if !is_cd {
                state
                    .wal
                    .append_query(&q.name, q.qtype, log_id, 2, lat, "DNSSEC_BOGUS");
                state.log_query_dnssec(
                    &q.name,
                    q.qtype,
                    log_id,
                    proto,
                    "SERVFAIL",
                    2,
                    lat,
                    "dnssec_bogus",
                    "DNSSEC",
                    "BOGUS",
                    dnssec_alg_str,
                    dnssec_tag,
                    false,
                );
                let mut servfail = build_servfail_response(query_wire);
                parser::append_ede_if_edns(
                    &mut servfail,
                    query_wire,
                    6,
                    dnssec_res
                        .failure_reason
                        .as_deref()
                        .unwrap_or("DNSSEC validation failure (RFC 4035 Section 5.5)"),
                );
                state.metrics.record_latency(query_start.elapsed());
                return (
                    servfail,
                    "DNSSEC_BOGUS",
                    "BOGUS".to_string(),
                    Some("dnssec_bogus"),
                );
            } else {
                parser::append_ede_if_edns(
                    &mut upstream_resp,
                    query_wire,
                    6,
                    dnssec_res
                        .failure_reason
                        .as_deref()
                        .unwrap_or("DNSSEC validation failure"),
                );
            }
        }

        if dnssec_res.status != DnssecStatus::Bogus {
            record_allowed_resolution(&state, client_ip, &q.name, rcode, profile.is_some()).await;
        }
        if let Some(ttl) = parser::extract_soa_minimum_ttl(&upstream_resp) {
            crate::dns::cache::DnsCache::cap_response_ttl(&mut upstream_resp, ttl);
        }
        if let Some(profile) = profile
            && dnssec_res.status != DnssecStatus::Bogus
        {
            cache_upstream_response(&state, &q.name, q.qtype, profile, &upstream_resp).await;
        }
        state
            .wal
            .append_query(&q.name, q.qtype, log_id, rcode, lat, "RESOLVED");
        state.log_query_dnssec(
            &q.name,
            q.qtype,
            log_id,
            proto,
            "RESOLVED",
            rcode,
            lat,
            if dnssec_res.status == DnssecStatus::Bogus {
                "bogus_dnssec"
            } else {
                "none"
            },
            &upstream_name,
            &dnssec_str,
            dnssec_alg_str,
            dnssec_tag,
            is_ad,
        );
        state.metrics.record_latency(query_start.elapsed());

        echo_question(&mut upstream_resp, query_wire, parsed.question_bytes_len);
        (upstream_resp, "MISS", dnssec_str, None)
    } else {
        state.fingerprint.record_response(client_ip, 2);
        state
            .wal
            .append_query(&q.name, q.qtype, log_id, 2, 0, "FAIL");
        state.log_query_dnssec(
            &q.name, q.qtype, log_id, proto, "FAIL", 2, 0, "servfail", "none", "INSECURE", None,
            None, false,
        );
        let mut fail = build_servfail_response(query_wire);
        parser::append_ede_if_edns(
            &mut fail,
            query_wire,
            22,
            "All upstream resolvers unreachable",
        );
        state.metrics.record_latency(query_start.elapsed());
        (fail, "FAIL", "INSECURE".to_string(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prometheus_text_format() {
        let metrics = crate::telemetry::metrics::Metrics::new();
        metrics
            .requests
            .fetch_add(42, std::sync::atomic::Ordering::Relaxed);
        let output = metrics.prometheus_text(100, 1.5, 0);
        assert!(output.contains("amardns_queries_total 42"));
        assert!(output.contains("# TYPE amardns_queries_total counter"));
        assert!(output.contains("amardns_cache_entries 100"));
    }

    async fn local_resolver() -> (
        Arc<AppState>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let state = Arc::new(AppState::new(crate::config::Config::for_test()));
        state.blocking_enabled.store(false, Ordering::Relaxed);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        state
            .upstreams
            .use_local_fixture(listener.local_addr().unwrap());
        let fixture_calls = calls.clone();
        let router = Router::new().route(
            "/dns-query",
            axum::routing::post(move |body: Bytes| {
                fixture_calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
                    let parsed = parser::parse_dns_query(&body).unwrap();
                    let name = parsed.question.unwrap().name;
                    let mut wire = body[..12 + parsed.question_bytes_len].to_vec();
                    wire[2] = 0x81;
                    wire[3] = 0xa0 | (body[3] & 0x10);
                    wire[10..12].fill(0);
                    if name == "old-signature.example" {
                        wire[7] = 2;
                        wire.extend_from_slice(&[
                            192, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34,
                        ]);
                        wire.extend_from_slice(&[192, 12, 0, 46, 0, 1, 0, 0, 1, 44, 0, 20]);
                        wire.extend_from_slice(&[
                            0, 1, 13, 2, 0, 0, 1, 44, 0x5f, 0x5e, 0x10, 0, 0x59, 0x68, 0x2f, 0,
                            0x12, 0x34, 0, 1,
                        ]);
                    } else {
                        wire[3] |= 3;
                        wire[9] = 1;
                        // SOA TTL 300, MINIMUM 30. Both domain names are the root.
                        wire.extend_from_slice(&[192, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 22, 0, 0]);
                        wire.extend_from_slice(&[0; 16]);
                        wire.extend_from_slice(&30u32.to_be_bytes());
                    }
                    ([(header::CONTENT_TYPE, "application/dns-message")], wire)
                }
            }),
        );
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (state, calls, task)
    }

    #[tokio::test]
    async fn authenticated_data_and_negative_response_follow_wire_and_json_policy() {
        use axum::body::to_bytes;
        let (state, calls, task) = local_resolver().await;
        let client = SocketAddr::from(([127, 0, 0, 1], 2000));
        let query = parser::build_query_wire("missing.example", 1);
        for result in ["MISS", "HIT"] {
            let (answer, hit, _, reason) =
                process_dns_wire_packet_full(state.clone(), &query, client.ip(), None, "Plain")
                    .await;
            assert_eq!(hit, result);
            assert_eq!(reason, None);
            assert_eq!(answer[3] & 0x2f, 3);
            assert_eq!(&answer[6..10], &[0, 0, 0, 1]);
            assert_eq!(parser::response_cache_ttl(&answer), Some(30));
        }
        let params: DnsQueryParam =
            serde_json::from_value(serde_json::json!({"name":"missing.example","type":"A"}))
                .unwrap();
        let response = doh_json_handler(
            Version::HTTP_2,
            State(state.clone()),
            ConnectInfo(client),
            HeaderMap::new(),
            Query(params),
        )
        .await;
        assert_eq!(response.headers()["x-cache"], "HIT");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=30"
        );
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(json["Status"], 3);
        assert_eq!(json["AD"], false);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let mut checked = parser::build_query_wire("old-signature.example", 1);
        let (fail, _, verdict, _) =
            process_dns_wire_packet_full(state.clone(), &checked, client.ip(), None, "DoH").await;
        assert_eq!((fail[3] & 15, verdict.as_str()), (2, "BOGUS"));
        checked[3] = 0x10;
        let (unchecked, _, verdict, _) =
            process_dns_wire_packet_full(state, &checked, client.ip(), None, "DoH").await;
        assert_eq!((unchecked[3] & 0x3f, verdict.as_str()), (0x10, "BOGUS"));
        task.abort();
    }

    #[tokio::test]
    async fn concurrent_queries_share_only_matching_flags_and_restore_ids() {
        let (state, calls, task) = local_resolver().await;
        let a = parser::build_query_wire("missing.example", 1);
        let mut b = a.clone();
        b[1] = 0xaa;
        let mut cd = a.clone();
        cd[3] |= 0x10;
        let (one, two, three) = tokio::join!(
            state.upstreams.resolve(&a),
            state.upstreams.resolve(&b),
            state.upstreams.resolve(&cd)
        );
        let [one, two, three] = [one, two, three].map(|v| v.unwrap().0);
        assert_eq!(one[..2], a[..2]);
        assert_eq!(two[..2], b[..2]);
        assert_eq!(one[3] & 0x10, 0);
        assert_eq!(three[3] & 0x10, 0x10);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        task.abort();
    }

    #[tokio::test]
    async fn test_aerocache_dns_rebinding_interception_and_rejection() {
        let config = crate::config::Config::for_test();
        let state = Arc::new(AppState::new(config));

        // 1. Synthesize a DNS response containing a private rebind IP (127.0.0.1)
        let mut rebind_resp = vec![
            0x12, 0x34, 0x81, 0x80, // Response, RD=1, RA=1, NOERROR
            0x00, 0x01, 0x00, 0x01, // QDCOUNT=1, ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: rebind.evil.com (A, IN)
        rebind_resp.extend_from_slice(&[
            0x06, b'r', b'e', b'b', b'i', b'n', b'd', 0x04, b'e', b'v', b'i', b'l', 0x03, b'c',
            b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ]);
        // Answer: rebind.evil.com -> 127.0.0.1
        rebind_resp.extend_from_slice(&[
            0xc0, 0x0c, // Name pointer
            0x00, 0x01, 0x00, 0x01, // Type A, Class IN
            0x00, 0x00, 0x00, 0x3c, // TTL: 60s
            0x00, 0x04, // RDLENGTH: 4
            127, 0, 0, 1, // 127.0.0.1 (Loopback)
        ]);

        // 2. Verify AeroCache refuses to insert rebind responses directly
        state
            .cache
            .insert_with_grace("rebind.evil.com", 1, rebind_resp.clone(), 60, 60)
            .await;
        assert!(
            state
                .cache
                .get("rebind.evil.com", 1, 0x1234)
                .await
                .is_none(),
            "AeroCache must reject caching rebind IPs!"
        );

        // Simulate a private answer left in the cache after a bypass was removed.
        state
            .cache
            .insert_with_grace_allowed("rebind.evil.com", 1, rebind_resp.clone(), 60, 60, true)
            .await;

        // Verify the cached answer is blocked without relying on a live upstream.
        let query_wire = crate::dns::parser::build_query_wire("rebind.evil.com", 1);
        let client_ip = IpAddr::from([198, 51, 100, 1]);
        let resp =
            process_dns_wire_packet(state.clone(), &query_wire, client_ip, None, "DoH").await;
        let rebind_detected = crate::dns::parser::extract_rebind_ip(&resp);
        assert!(
            rebind_detected.is_none(),
            "Response must not leak private IP!"
        );

        // 4. Verify that adding domain to Bypasslist allows caching and resolving private IP (exempt from RebindGuard)
        state
            .custom_bypasslist
            .write()
            .insert("rebind.evil.com".to_string());
        state
            .cache
            .insert_with_grace_allowed("rebind.evil.com", 1, rebind_resp.clone(), 60, 60, true)
            .await;
        assert!(
            state
                .cache
                .get("rebind.evil.com", 1, 0x1234)
                .await
                .is_some(),
            "Bypassed domain must be allowed to cache private/internal IP in AeroCache!"
        );
        let resp_bypassed =
            process_dns_wire_packet(state.clone(), &query_wire, client_ip, None, "DoH").await;
        let rebind_bypassed_ip = crate::dns::parser::extract_rebind_ip(&resp_bypassed);
        assert_eq!(
            rebind_bypassed_ip,
            Some(IpAddr::from([127, 0, 0, 1])),
            "Bypassed domain must resolve private IP without being dropped by RebindGuard!"
        );

        // 5. Verify that adding domain to Whitelist (NOT bypasslist) does NOT exempt it from RebindGuard
        state
            .custom_whitelist
            .write()
            .insert("rebind2.evil.com".to_string());
        let mut rebind_wl_resp = vec![
            0x12, 0x34, 0x81, 0x80, // Response, RD=1, RA=1, NOERROR
            0x00, 0x01, 0x00, 0x01, // QDCOUNT=1, ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        rebind_wl_resp.extend_from_slice(&[
            0x07, b'r', b'e', b'b', b'i', b'n', b'd', b'2', 0x04, b'e', b'v', b'i', b'l', 0x03,
            b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ]);
        rebind_wl_resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 0, 0, 1,
        ]);
        let is_wl_bypassed = state.is_bypassed("rebind2.evil.com");
        assert!(
            !is_wl_bypassed,
            "Whitelisted domain must not be considered bypassed"
        );
        state
            .cache
            .insert_with_grace_allowed(
                "rebind2.evil.com",
                1,
                rebind_wl_resp.clone(),
                60,
                60,
                is_wl_bypassed,
            )
            .await;
        assert!(
            state
                .cache
                .get("rebind2.evil.com", 1, 0x1234)
                .await
                .is_none(),
            "Whitelisted domain MUST NOT be allowed to cache private rebind IP!"
        );
    }

    #[test]
    fn correlate_only_answers_to_the_original_question() {
        let request = parser::build_query_wire("first.example", 1);
        let response = build_blocked_response(&request, true);
        assert!(parser::response_matches_query(&request, &response));
        assert!(!parser::response_matches_query(
            &parser::build_query_wire("second.example", 1),
            &response
        ));
        assert!(!parser::response_matches_query(
            &parser::build_query_wire("first.example", 28),
            &response
        ));
    }
}
