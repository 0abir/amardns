use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::SystemTime;

use super::{DomainReq, broadcast_peer_sync};
use crate::security::auth::{AuthRole, check_auth};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Blocklist
        .route(
            "/api/blocklist",
            get(get_blocklist)
                .post(add_blocklist)
                .delete(delete_blocklist),
        )
        .route(
            "/api/blocklist/",
            get(get_blocklist)
                .post(add_blocklist)
                .delete(delete_blocklist),
        )
        .route(
            "/api/blocklist/{key}",
            get(get_blocklist_key)
                .post(add_blocklist_key)
                .delete(delete_blocklist_key),
        )
        .route("/api/blocklist/clear", post(clear_blocklist))
        .route("/api/blocklist/clear/", post(clear_blocklist))
        .route("/api/blocklist/clear/{key}", post(clear_blocklist_key))
        // Whitelist
        .route(
            "/api/whitelist",
            get(get_whitelist)
                .post(add_whitelist)
                .delete(delete_whitelist),
        )
        .route(
            "/api/whitelist/",
            get(get_whitelist)
                .post(add_whitelist)
                .delete(delete_whitelist),
        )
        .route(
            "/api/whitelist/{key}",
            get(get_whitelist_key)
                .post(add_whitelist_key)
                .delete(delete_whitelist_key),
        )
        .route("/api/whitelist/clear", post(clear_whitelist))
        .route("/api/whitelist/clear/", post(clear_whitelist))
        .route("/api/whitelist/clear/{key}", post(clear_whitelist_key))
        // Bypasslist
        .route(
            "/api/bypasslist",
            get(get_bypasslist)
                .post(add_bypasslist)
                .delete(delete_bypasslist),
        )
        .route(
            "/api/bypasslist/",
            get(get_bypasslist)
                .post(add_bypasslist)
                .delete(delete_bypasslist),
        )
        .route(
            "/api/bypasslist/{key}",
            get(get_bypasslist_key)
                .post(add_bypasslist_key)
                .delete(delete_bypasslist_key),
        )
        .route("/api/bypasslist/clear", post(clear_bypasslist))
        .route("/api/bypasslist/clear/", post(clear_bypasslist))
        .route("/api/bypasslist/clear/{key}", post(clear_bypasslist_key))
        // Auto-block
        .route(
            "/api/auto-block",
            post(add_auto_block).delete(delete_auto_block),
        )
        .route(
            "/api/auto-block/",
            post(add_auto_block).delete(delete_auto_block),
        )
        .route(
            "/api/auto-block/{key}",
            post(add_auto_block_key).delete(delete_auto_block_key),
        )
        // Heatmap
        .route("/api/heatmap/top", get(get_heatmap_top))
        .route("/api/heatmap/top/", get(get_heatmap_top))
        .route("/api/heatmap/top/{key}", get(get_heatmap_top_key))
        .route("/api/heatmap/lookup", get(heatmap_lookup))
        .route("/api/heatmap/lookup/", get(heatmap_lookup))
        .route("/api/heatmap/lookup/{key}", get(heatmap_lookup_key))
        // DGA
        .route("/api/dga-test", post(dga_test))
        .route("/api/dga-test/", post(dga_test))
        .route("/api/dga-test/{key}", post(dga_test_key))
        // Feature 9: Scheduled Blocking Rules
        .route("/api/schedule", get(get_schedule).post(add_schedule))
        .route("/api/schedule/", get(get_schedule).post(add_schedule))
        .route("/api/schedule/{id}", delete(delete_schedule))
        .route("/api/schedule/{id}/{key}", delete(delete_schedule_key))
}

// ── Blocklist Handlers ──────────────────────────────────────────────────────

pub(super) fn persistence_error(error: std::io::Error) -> Response {
    tracing::error!(%error, "Could not persist DNS policy change");
    (StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"ok": false, "error": "Could not persist DNS policy change"}))).into_response()
}

fn pending_rules(
    payload: &DomainReq,
    sanitize: impl Fn(&str) -> Result<String, &'static str>,
    already_exists: impl Fn(&str) -> bool,
) -> (Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut skipped = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in payload.domain.iter().chain(payload.domains.iter().flatten()) {
        match sanitize(raw) {
            Ok(clean) if already_exists(&clean) || !seen.insert(clean.clone()) => {
                skipped.push(format!("{clean} already exists"));
            }
            Ok(clean) => added.push(clean),
            Err(error) => skipped.push(format!("{}: {error}", raw.trim())),
        }
    }
    (added, skipped)
}

pub async fn get_blocklist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_blocklist(&state, None, &headers).await
}

pub async fn get_blocklist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_blocklist(&state, Some(&key), &headers).await
}

pub async fn handle_get_blocklist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/blocklist");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" })),
        ).into_response();
    }

    let guard = state.custom_blocklist.read();
    let domains: Vec<serde_json::Value> = guard
        .values()
        .take(1000)
        .map(|entry| {
            serde_json::json!({
                "domain": entry.domain,
                "reason": entry.reason,
                "source": entry.source,
                "tag": entry.tag,
                "auto": entry.auto,
                "createdAt": entry.created_at
            })
        })
        .collect();
    Json(serde_json::json!({ "ok": true, "domains": domains })).into_response()
}

pub async fn add_blocklist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_blocklist(&state, None, &headers, payload).await
}

pub async fn add_blocklist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_blocklist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_add_blocklist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/blocklist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let (added, skipped) = {
        let mut rules = state.custom_blocklist.write();
        let (domains, skipped) = pending_rules(&payload,
            crate::security::sanitizer::sanitize_domain, |domain| rules.contains_key(domain));
        let created_at = SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        let entries: Vec<_> = domains
            .into_iter()
            .map(|domain| crate::state::BlockEntry {
                domain,
                reason: payload.reason.clone().unwrap_or_else(|| "manual".to_string()),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at,
            })
            .collect();
        if !entries.is_empty()
            && let Err(error) = state.wal.add_block_entries(&entries)
        {
            return persistence_error(error);
        }
        let added = entries.len();
        for entry in entries {
            rules.insert(entry.domain.clone(), entry);
        }
        (added, skipped)
    };
    state.flush_all_caches().await;

    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/blocklist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("blocklist_added", &format!("Added {} domain(s)", added));
    Json(serde_json::json!({
        "ok": true,
        "added": added,
        "skipped": skipped
    }))
    .into_response()
}

pub async fn delete_blocklist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_blocklist(&state, None, &headers, payload).await
}

pub async fn delete_blocklist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_blocklist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_delete_blocklist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/blocklist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let raw = payload.domain.clone().unwrap_or_default();
    let clean = match crate::security::sanitizer::sanitize_domain(&raw) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "ok": false, "error": format!("invalid domain: {}", err) }),
                ),
            )
                .into_response();
        }
    };
    {
        let mut rules = state.custom_blocklist.write();
        if let Err(error) = state.wal.remove_rules("B", [clean.as_str()]) {
            return persistence_error(error);
        }
        rules.remove(&clean);
    }
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::DELETE,
        "/api/blocklist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("blocklist_removed", &clean);
    Json(serde_json::json!({ "ok": true, "domain": clean })).into_response()
}

pub async fn clear_blocklist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_clear_blocklist(&state, None, &headers).await
}

pub async fn clear_blocklist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_blocklist(&state, Some(&key), &headers).await
}

pub async fn handle_clear_blocklist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/blocklist/clear");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    {
        let mut rules = state.custom_blocklist.write();
        if let Err(error) = state.wal.clear_rules("B") {
            return persistence_error(error);
        }
        rules.clear();
    }
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/blocklist/clear",
        None,
    );
    state.log_action("blocklist_cleared", "admin");
    Json(serde_json::json!({ "ok": true })).into_response()
}

// ── Whitelist Handlers ──────────────────────────────────────────────────────

pub async fn get_whitelist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_whitelist(&state, None, &headers).await
}

pub async fn get_whitelist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_whitelist(&state, Some(&key), &headers).await
}

pub async fn handle_get_whitelist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/whitelist");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" })),
        ).into_response();
    }
    let manual = state.custom_whitelist.read();
    let observed = state.observed_whitelists.read();
    let mut domains: Vec<serde_json::Value> = Vec::with_capacity(manual.len() + observed.len());
    for entry in observed.values() {
        let is_manual = manual.contains(&entry.domain);
        domains.push(serde_json::json!({
            "domain": entry.domain,
            "reason": entry.reason,
            "source": if is_manual { "manual" } else { entry.source.as_str() },
            "tag": if is_manual { "MANUAL" } else { entry.tag.as_str() },
            "createdAt": entry.created_at
        }));
    }
    for domain in manual.iter() {
        if !observed.contains_key(domain) {
            domains.push(serde_json::json!({
                "domain": domain,
                "reason": "manual",
                "source": "manual",
                "tag": "MANUAL",
                "createdAt": 0
            }));
        }
    }
    Json(serde_json::json!({ "ok": true, "domains": domains })).into_response()
}

pub async fn add_whitelist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_whitelist(&state, None, &headers, payload).await
}

pub async fn add_whitelist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_whitelist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_add_whitelist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/whitelist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let (added_domains, skipped) = {
        let mut rules = state.custom_whitelist.write();
        let (domains, skipped) = pending_rules(&payload,
            crate::security::sanitizer::sanitize_domain, |domain| rules.contains(domain));
        if !domains.is_empty()
            && let Err(error) = state.wal.add_rules("W", domains.iter().map(String::as_str))
        {
            return persistence_error(error);
        }
        rules.extend(domains.iter().cloned());
        (domains, skipped)
    };
    let added = added_domains.len();
    state.flush_all_caches().await;
    for dom in &added_domains {
        state.cache.invalidate_negative(dom).await;
    }

    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/whitelist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("whitelist_added", &format!("Added {} domain(s)", added));
    Json(serde_json::json!({
        "ok": true,
        "added": added,
        "skipped": skipped
    }))
    .into_response()
}

pub async fn delete_whitelist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_whitelist(&state, None, &headers, payload).await
}

pub async fn delete_whitelist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_whitelist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_delete_whitelist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/whitelist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let raw = payload.domain.clone().unwrap_or_default();
    let clean = match crate::security::sanitizer::sanitize_domain(&raw) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "ok": false, "error": format!("invalid domain: {}", err) }),
                ),
            )
                .into_response();
        }
    };
    {
        let mut rules = state.custom_whitelist.write();
        if rules.contains(&clean) {
            if let Err(error) = state.wal.remove_rules("W", [clean.as_str()]) {
                return persistence_error(error);
            }
            rules.remove(&clean);
        }
    }
    state.observed_whitelists.write().remove(&clean);
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::DELETE,
        "/api/whitelist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("whitelist_removed", &clean);
    Json(serde_json::json!({ "ok": true, "domain": clean })).into_response()
}

pub async fn clear_whitelist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_clear_whitelist(&state, None, &headers).await
}

pub async fn clear_whitelist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_whitelist(&state, Some(&key), &headers).await
}

pub async fn handle_clear_whitelist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/whitelist/clear");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    {
        let mut rules = state.custom_whitelist.write();
        if let Err(error) = state.wal.clear_rules("W") {
            return persistence_error(error);
        }
        rules.clear();
    }
    state.observed_whitelists.write().clear();
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/whitelist/clear",
        None,
    );
    state.log_action("whitelist_cleared", "admin");
    Json(serde_json::json!({ "ok": true })).into_response()
}

// ── Bypasslist Handlers ─────────────────────────────────────────────────────

pub async fn get_bypasslist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_bypasslist(&state, None, &headers).await
}

pub async fn get_bypasslist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_bypasslist(&state, Some(&key), &headers).await
}

pub async fn handle_get_bypasslist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/bypasslist");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" })),
        ).into_response();
    }
    let list: Vec<String> = state.custom_bypasslist.read().iter().cloned().collect();
    Json(serde_json::json!({ "ok": true, "domains": list })).into_response()
}

pub async fn add_bypasslist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_bypasslist(&state, None, &headers, payload).await
}

pub async fn add_bypasslist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_bypasslist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_add_bypasslist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/bypasslist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let (added_domains, skipped) = {
        let mut rules = state.custom_bypasslist.write();
        let (domains, skipped) = pending_rules(&payload,
            crate::security::sanitizer::sanitize_bypass_domain, |domain| rules.contains(domain));
        if !domains.is_empty()
            && let Err(error) = state.wal.add_rules("BP", domains.iter().map(String::as_str))
        {
            return persistence_error(error);
        }
        rules.extend(domains.iter().cloned());
        (domains, skipped)
    };
    let added = added_domains.len();
    state.flush_all_caches().await;
    for dom in &added_domains {
        state.cache.invalidate_negative(dom).await;
    }

    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/bypasslist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("bypasslist_added", &format!("Added {} domain(s)", added));
    Json(serde_json::json!({
        "ok": true,
        "added": added,
        "skipped": skipped
    }))
    .into_response()
}

pub async fn delete_bypasslist(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_bypasslist(&state, None, &headers, payload).await
}

pub async fn delete_bypasslist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_bypasslist(&state, Some(&key), &headers, payload).await
}

pub async fn handle_delete_bypasslist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/bypasslist");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    let raw = payload.domain.clone().unwrap_or_default();
    let clean = match crate::security::sanitizer::sanitize_bypass_domain(&raw) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "ok": false, "error": format!("invalid domain: {}", err) }),
                ),
            )
                .into_response();
        }
    };
    {
        let mut rules = state.custom_bypasslist.write();
        if let Err(error) = state.wal.remove_rules("BP", [clean.as_str()]) {
            return persistence_error(error);
        }
        rules.remove(&clean);
    }
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::DELETE,
        "/api/bypasslist",
        Some(serde_json::json!(payload)),
    );
    state.log_action("bypasslist_removed", &clean);
    Json(serde_json::json!({ "ok": true, "domain": clean })).into_response()
}

pub async fn clear_bypasslist(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_clear_bypasslist(&state, None, &headers).await
}

pub async fn clear_bypasslist_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_bypasslist(&state, Some(&key), &headers).await
}

pub async fn handle_clear_bypasslist(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/bypasslist/clear");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." })),
        ).into_response();
    }

    {
        let mut rules = state.custom_bypasslist.write();
        if let Err(error) = state.wal.clear_rules("BP") {
            return persistence_error(error);
        }
        rules.clear();
    }
    state.flush_all_caches().await;
    broadcast_peer_sync(
        headers,
        &state.config.dns_master_key,
        reqwest::Method::POST,
        "/api/bypasslist/clear",
        None,
    );
    state.log_action("bypasslist_cleared", "admin");
    Json(serde_json::json!({ "ok": true })).into_response()
}

// ── Auto-Block Handlers ─────────────────────────────────────────────────────

pub async fn add_auto_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_auto_block(&state, None, &headers, payload).await
}

pub async fn add_auto_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_add_auto_block(&state, Some(&key), &headers, payload).await
}

pub async fn handle_add_auto_block(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/auto-block");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." }))).into_response();
    }

    if let Some(ref raw) = payload.domain {
        if let Ok(clean) = crate::security::sanitizer::sanitize_domain(raw) {
            let now = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let entry = crate::state::BlockEntry {
                domain: clean.clone(),
                reason: payload
                    .reason
                    .clone()
                    .unwrap_or_else(|| "ai_auto_block".to_string()),
                source: "ai".to_string(),
                tag: "AI".to_string(),
                auto: true,
                created_at: now,
            };
            let mut rules = state.custom_blocklist.write();
            if let Err(error) = state.wal.add_block_entries(std::slice::from_ref(&entry)) {
                return persistence_error(error);
            }
            rules.insert(clean.clone(), entry);
            state.log_action("auto_block_added", &clean);
        }
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub async fn delete_auto_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_auto_block(&state, None, &headers, payload).await
}

pub async fn delete_auto_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    handle_delete_auto_block(&state, Some(&key), &headers, payload).await
}

pub async fn handle_delete_auto_block(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: DomainReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/auto-block");
    if auth == AuthRole::None {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key required" })),
        )
            .into_response();
    }
    if auth == AuthRole::View {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "ok": false, "error": "Forbidden: Generated tokens are view-only. No changes can be made." }))).into_response();
    }

    if let Some(ref raw) = payload.domain {
        if let Ok(clean) = crate::security::sanitizer::sanitize_domain(raw) {
            let mut rules = state.custom_blocklist.write();
            if let Err(error) = state.wal.remove_rules("B", [clean.as_str()]) {
                return persistence_error(error);
            }
            rules.remove(&clean);
            state.log_action("auto_block_removed", &clean);
        }
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

// ── Heatmap Handlers ────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct HeatmapLookupQuery {
    pub domain: Option<String>,
}

pub async fn get_heatmap_top(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/heatmap/top");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Authentication required" }))).into_response();
    }
    let guard = state.heatmap.read();
    let mut entries: Vec<_> = guard.iter().collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.1.total));

    let top: Vec<serde_json::Value> = entries
        .iter()
        .take(32)
        .map(|(domain, rec)| {
            let max_val = *rec.hourly.iter().max().unwrap_or(&0);
            let peak_hour = rec.hourly.iter().position(|&v| v == max_val).unwrap_or(0);
            serde_json::json!({
                "domain": domain,
                "total": rec.total,
                "peak": peak_hour,
                "peakRps": max_val,
                "hourly": rec.hourly
            })
        })
        .collect();

    Json(serde_json::json!({
        "ok": true,
        "domains": top,
        "total": guard.len()
    }))
    .into_response()
}

pub async fn get_heatmap_top_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/heatmap/top");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Invalid key" })),
        )
            .into_response();
    }
    let guard = state.heatmap.read();
    let mut entries: Vec<_> = guard.iter().collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.1.total));

    let top: Vec<serde_json::Value> = entries
        .iter()
        .take(32)
        .map(|(domain, rec)| {
            let max_val = *rec.hourly.iter().max().unwrap_or(&0);
            let peak_hour = rec.hourly.iter().position(|&v| v == max_val).unwrap_or(0);
            serde_json::json!({
                "domain": domain,
                "total": rec.total,
                "peak": peak_hour,
                "peakRps": max_val,
                "hourly": rec.hourly
            })
        })
        .collect();

    Json(serde_json::json!({
        "ok": true,
        "domains": top,
        "total": guard.len()
    }))
    .into_response()
}

pub fn handle_heatmap_lookup(
    state: &AppState,
    domain_opt: Option<&str>,
) -> Json<serde_json::Value> {
    let raw = domain_opt.unwrap_or_default();
    let clean = match crate::security::sanitizer::sanitize_domain(raw) {
        Ok(c) => c,
        Err(_) => return Json(serde_json::json!({ "ok": true, "domain": "", "found": false })),
    };
    let guard = state.heatmap.read();
    if let Some(rec) = guard.get(&clean) {
        let max_val = *rec.hourly.iter().max().unwrap_or(&0);
        let peak_hour = rec.hourly.iter().position(|&v| v == max_val).unwrap_or(0);
        Json(serde_json::json!({
            "ok": true,
            "found": true,
            "domain": clean,
            "total": rec.total,
            "peak": peak_hour,
            "peakRps": max_val,
            "hourly": rec.hourly
        }))
    } else {
        Json(serde_json::json!({
            "ok": true,
            "domain": clean,
            "found": false
        }))
    }
}

pub async fn heatmap_lookup(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HeatmapLookupQuery>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/heatmap/lookup");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Authentication required" }))).into_response();
    }
    handle_heatmap_lookup(&state, query.domain.as_deref()).into_response()
}

pub async fn heatmap_lookup_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    Query(query): Query<HeatmapLookupQuery>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/heatmap/lookup");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Invalid key" })),
        )
            .into_response();
    }
    handle_heatmap_lookup(&state, query.domain.as_deref()).into_response()
}

// ── DGA Test Handlers ───────────────────────────────────────────────────────

pub async fn dga_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/dga-test");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Authentication required" })),
        ).into_response();
    }
    handle_dga_test(&state, payload).into_response()
}

pub async fn dga_test_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<DomainReq>,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/dga-test");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Invalid key" })),
        )
            .into_response();
    }
    handle_dga_test(&state, payload).into_response()
}

fn handle_dga_test(state: &AppState, payload: DomainReq) -> Json<serde_json::Value> {
    let raw = payload.domain.unwrap_or_default();
    let clean = match crate::security::sanitizer::sanitize_domain(&raw) {
        Ok(c) => c,
        Err(err) => {
            return Json(
                serde_json::json!({ "ok": false, "error": format!("Invalid domain: {}", err) }),
            );
        }
    };
    let is_dga = crate::security::heuristics::is_dga_threat(&clean);
    let is_alike = crate::security::heuristics::is_lookalike_threat(&clean);
    let (features, entropy) = state.brain.extract_features(&clean);
    let (neural_score, verdict) = state.brain.evaluate(&clean);
    let is_blocked = is_dga || is_alike || neural_score > 0.85;

    let action = if is_blocked {
        "HARD_BLOCK"
    } else {
        "ALLOW_SAFE"
    };
    let reason = if is_dga {
        "dga_algorithmic_threat"
    } else if is_alike {
        "typosquat_lookalike"
    } else if neural_score > 0.85 {
        "neural_threat"
    } else {
        "benign"
    };

    let utility_proof = if is_dga {
        format!(
            "Zero-Day DGA intercepted (Entropy {:.2}); prevented algorithmic botnet connection",
            entropy
        )
    } else if is_alike {
        "Brand impersonation lookalike detected; credential theft averted".to_string()
    } else if neural_score > 0.85 {
        format!(
            "Neural network pattern matched threat (Probability {:.1}%); blocked before static feed",
            neural_score * 100.0
        )
    } else {
        "Safe domain reputation verified; 0ms local resolution allowed".to_string()
    };

    Json(serde_json::json!({
        "ok": true,
        "domain": clean,
        "entropy": (entropy * 100.0).round() / 100.0,
        "isDga": is_dga,
        "isLookalike": is_alike,
        "neuralScore": (neural_score * 1000.0).round() / 1000.0,
        "verdict": verdict,
        "blocked": is_blocked,
        "action": action,
        "reason": reason,
        "utilityProof": utility_proof,
        "features": {
            "domainLengthRatio": (features[0] * 100.0).round() / 100.0,
            "shannonEntropyRatio": (features[1] * 100.0).round() / 100.0,
            "vowelRatio": (features[2] * 100.0).round() / 100.0,
            "digitRatio": (features[3] * 100.0).round() / 100.0,
            "consonantClusterRatio": (features[4] * 100.0).round() / 100.0,
            "markovBigramAnomaly": (features[5] * 100.0).round() / 100.0,
            "brandSquattingRisk": (features[6] * 100.0).round() / 100.0,
            "domainIqHistory": (features[7] * 100.0).round() / 100.0,
        },
        "score": (neural_score * 100.0).clamp(0.0, 100.0).round() as u32
    }))
}

// ── Feature 9: Scheduled Blocking Rules ──────────────────────────────────────

pub async fn get_schedule(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/schedule");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    handle_get_schedule(&state)
}

fn handle_get_schedule(state: &AppState) -> Response {
    let rules = state.schedule_store.list_rules();
    Json(serde_json::json!({
        "ok": true,
        "count": rules.len(),
        "scheduleBlocks": state.metrics.schedule_blocks.load(std::sync::atomic::Ordering::Relaxed),
        "rules": rules
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct AddScheduleReq {
    pub domain: String,
    #[serde(rename = "startHour")]
    pub start_hour: u8,
    #[serde(rename = "endHour")]
    pub end_hour: u8,
    #[serde(rename = "tzOffset", default)]
    pub tz_offset: i8,
    #[serde(default)]
    pub reason: String,
}

pub async fn add_schedule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<AddScheduleReq>,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/schedule");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Admin key required"})),
        )
            .into_response();
    }
    handle_add_schedule(&state, body)
}

fn handle_add_schedule(state: &AppState, body: AddScheduleReq) -> Response {
    let clean_domain = match crate::security::sanitizer::sanitize_domain(&body.domain) {
        Ok(d) => d,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok":false,"error":format!("Invalid domain: {}", err)})),
            )
                .into_response();
        }
    };
    if body.start_hour > 23 || body.end_hour > 23 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok":false,"error":"Hours must be 0-23"})),
        )
            .into_response();
    }
    let reason = if body.reason.is_empty() {
        format!("Blocked {}-{}h", body.start_hour, body.end_hour)
    } else {
        body.reason
    };
    const MAX_ID: u64 = (1 << 53) - 1;
    let mut bytes = [0; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let id = (u64::from_be_bytes(bytes) & MAX_ID).max(1);
    let rule = crate::security::schedule::ScheduleRule {
        id,
        domain_pattern: clean_domain.clone(),
        start_hour: body.start_hour,
        end_hour: body.end_hour,
        tz_offset_hours: body.tz_offset,
        reason,
        created_at: SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    };
    if let Err(error) = state.schedule_store.add_rule(rule, &state.wal) {
        if matches!(
            error.kind(),
            std::io::ErrorKind::QuotaExceeded | std::io::ErrorKind::AlreadyExists
        ) {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"ok":false,"error":error.to_string()})),
            )
                .into_response();
        }
        return persistence_error(error);
    }
    Json(serde_json::json!({
        "ok": true,
        "id": id,
        "domain": clean_domain,
        "startHour": body.start_hour,
        "endHour": body.end_hour,
        "tzOffset": body.tz_offset,
        "message": "Schedule rule added"
    }))
    .into_response()
}

pub async fn delete_schedule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/schedule");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Admin key required"})),
        )
            .into_response();
    }
    handle_delete_schedule(&state, id)
}

pub async fn delete_schedule_key(
    State(state): State<Arc<AppState>>,
    Path((id, key)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/schedule");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Admin key required"})),
        )
            .into_response();
    }
    handle_delete_schedule(&state, id)
}

fn handle_delete_schedule(state: &AppState, id: u64) -> Response {
    let removed = match state.schedule_store.remove_rule(id, &state.wal) {
        Ok(removed) => removed,
        Err(error) => return persistence_error(error),
    };
    Json(serde_json::json!({
        "ok": removed,
        "id": id,
        "message": if removed { "Rule removed" } else { "Rule not found" }
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn whitelist_api_lists_crossmatch_winners_like_blocklist_and_allows_delete() {
        let mut config = crate::config::Config::for_test();
        config.dns_master_key = "test-key".into();
        let state = AppState::new(config);

        state.feed_whitelist.write().exact.insert("safe-only.example".into());
        state.feed_whitelist.write().exact.insert("winner.example".into());
        state.threat_bloom.write().insert("winner.example");
        state.custom_whitelist.write().insert("manual.example".into());

        assert!(!state.check_domain("safe-only.example").0);
        assert!(!state.check_domain("winner.example").0);

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer test-key".parse().unwrap(),
        );
        let resp = handle_get_whitelist(&state, None, &headers).await;
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let domains = json["domains"].as_array().unwrap();
        assert_eq!(domains.len(), 3);
        assert!(domains.iter().any(|d| d["domain"] == "safe-only.example" && d["tag"] == "FEED"));
        assert!(domains.iter().any(|d| d["domain"] == "winner.example" && d["tag"] == "CROSSMATCH"));
        assert!(domains.iter().any(|d| d["domain"] == "manual.example" && d["tag"] == "MANUAL"));

        let del = handle_delete_whitelist(
            &state,
            None,
            &headers,
            DomainReq {
                domain: Some("winner.example".into()),
                domains: None,
                reason: None,
                source: None,
                ttl: None,
            },
        )
        .await;
        assert_eq!(del.status(), StatusCode::OK);
        assert!(!state.observed_whitelists.read().contains_key("winner.example"));
    }
}
