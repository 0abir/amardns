use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{BoolSetting, ModeSetting, NuclearWipeReq};
use crate::security::auth::{check_auth, generate_hmac_token};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Settings
        .route(
            "/api/settings/blocking",
            get(get_blocking).post(set_blocking),
        )
        .route(
            "/api/settings/blocking/",
            get(get_blocking).post(set_blocking),
        )
        .route(
            "/api/settings/blocking/{key}",
            get(get_blocking_key).post(set_blocking_key),
        )
        .route(
            "/api/settings/dns-mode",
            get(get_dns_mode).post(set_dns_mode),
        )
        .route(
            "/api/settings/dns-mode/",
            get(get_dns_mode).post(set_dns_mode),
        )
        .route(
            "/api/settings/dns-mode/{key}",
            get(get_dns_mode_key).post(set_dns_mode_key),
        )
        .route(
            "/api/settings/ttl-guard",
            get(get_ttl_guard).post(set_ttl_guard),
        )
        .route(
            "/api/settings/ttl-guard/{key}",
            get(get_ttl_guard_key).post(set_ttl_guard_key),
        )
        .route(
            "/api/settings/facebook-block",
            get(get_facebook_block).post(set_facebook_block),
        )
        .route(
            "/api/settings/facebook-block/",
            get(get_facebook_block).post(set_facebook_block),
        )
        .route(
            "/api/settings/facebook-block/{key}",
            get(get_facebook_block_key).post(set_facebook_block_key),
        )
        // Instant Shield (Dynamic Zero-Delay Blocklist)
        .route("/api/instant-block", get(get_instant_block))
        .route("/api/instant-block/", get(get_instant_block))
        .route("/api/instant-block/{key}", get(get_instant_block_key))
        .route("/api/instant-block/toggle", post(toggle_instant_block))
        .route("/api/instant-block/toggle/", post(toggle_instant_block))
        .route(
            "/api/instant-block/toggle/{key}",
            post(toggle_instant_block_key),
        )
        .route(
            "/api/instant-block/sources",
            post(save_instant_block_sources),
        )
        .route(
            "/api/instant-block/sources/",
            post(save_instant_block_sources),
        )
        .route(
            "/api/instant-block/sources/{key}",
            post(save_instant_block_sources_key),
        )
        .route("/api/instant-block/sync", post(sync_instant_block_sources))
        .route("/api/instant-block/sync/", post(sync_instant_block_sources))
        .route(
            "/api/instant-block/sync/{key}",
            post(sync_instant_block_sources_key),
        )
        .route(
            "/api/instant-block/clear",
            post(clear_instant_block_sources),
        )
        .route(
            "/api/instant-block/clear/",
            post(clear_instant_block_sources),
        )
        .route(
            "/api/instant-block/clear/{key}",
            post(clear_instant_block_sources_key),
        )
        // Upstreams
        .route("/api/upstreams/ranked", get(get_ranked_upstreams))
        .route("/api/upstreams/ranked/", get(get_ranked_upstreams))
        .route("/api/upstreams/ranked/{key}", get(get_ranked_upstreams_key))
        .route("/api/upstreams/sync", post(sync_upstreams))
        .route("/api/upstreams/sync/", post(sync_upstreams))
        .route("/api/upstreams/sync/{key}", post(sync_upstreams_key))
        // Reboot & System Restart
        .route("/api/system/reboot", post(reboot_handler))
        .route("/api/system/reboot/", post(reboot_handler))
        .route("/api/system/reboot/{key}", post(reboot_key_handler))
        .route("/{key}/api/system/reboot", post(reboot_key_handler))
        // Controls & Wipe
        .route("/api/reset-cb", post(reset_circuit_breakers))
        .route("/api/reset-cb/", post(reset_circuit_breakers))
        .route("/api/reset-cb/{key}", post(reset_circuit_breakers_key))
        .route("/api/self-heal", delete(clear_self_heal))
        .route("/api/self-heal/", delete(clear_self_heal))
        .route("/api/self-heal/{key}", delete(clear_self_heal_key))
        .route("/api/incident", delete(clear_incident))
        .route("/api/incident/", delete(clear_incident))
        .route("/api/incident/{key}", delete(clear_incident_key))
        .route("/api/nuclear-wipe", post(nuclear_wipe))
        .route("/api/nuclear-wipe/", post(nuclear_wipe))
        .route("/api/nuclear-wipe/{key}", post(nuclear_wipe_key))
        .route("/api/nuke-token", get(get_nuke_token))
        .route("/api/nuke-token/", get(get_nuke_token))
        .route("/api/nuke-token/{key}", get(get_nuke_token_key))
        .route("/api/token", get(get_token))
        .route("/api/token/", get(get_token))
        .route("/api/token/{key}", get(get_token_key))
        // Query Logs
        .route("/api/logs", get(get_logs))
        .route("/api/logs/", get(get_logs))
        .route("/api/logs/{key}", get(get_logs_key))
        // Passive DNS Timeline
        .route("/api/passive-dns", get(passive_dns_handler))
        .route("/api/passive-dns/", get(passive_dns_handler))
        .route("/api/passive-dns/{key}", get(passive_dns_key_handler))
        .route("/api/passive-dns/drifts", get(passive_dns_drifts_handler))
        .route("/api/passive-dns/drifts/", get(passive_dns_drifts_handler))
        .route(
            "/api/passive-dns/drifts/{key}",
            get(passive_dns_drifts_key_handler),
        )
        // Canary Domain Detection
        .route("/api/canary", get(canary_handler))
        .route("/api/canary/{key}", get(canary_key_handler))
        // Real-Time SSE Log Stream
        .route("/api/logs/stream", get(logs_stream_handler))
        .route("/api/logs/stream/{key}", get(logs_stream_handler_key))
        .route("/{key}/api/logs/stream", get(logs_stream_handler_key))
        // Cache & TTL stats
        .route("/api/cache/stats", get(cache_stats_handler))
        .route("/api/cache/stats/{key}", get(cache_stats_key))
        .route("/api/ttl/volatile", get(volatile_domains_handler))
        .route("/api/ttl/volatile/{key}", get(volatile_domains_key))
        // Self-Update & Rollback
        .route("/api/system/update", post(self_update_handler))
        .route("/api/system/update/", post(self_update_handler))
        .route("/api/system/update/{key}", post(self_update_key_handler))
        .route("/api/system/update/runtime", get(update_runtime))
        .route("/api/system/update/check", get(self_update_check_handler))
        .route("/api/system/update/check/", get(self_update_check_handler))
        .route(
            "/api/system/update/check/{key}",
            get(self_update_check_key_handler),
        )
        .route(
            "/api/system/update/releases",
            get(self_update_releases_handler),
        )
        .route(
            "/api/system/update/releases/",
            get(self_update_releases_handler),
        )
        .route(
            "/api/system/update/releases/{key}",
            get(self_update_releases_key_handler),
        )
        .route("/api/system/rollback", post(self_rollback_handler))
        .route("/api/system/rollback/", post(self_rollback_handler))
        .route(
            "/api/system/rollback/{key}",
            post(self_rollback_key_handler),
        )
        // Software Binary Management
        .route("/api/system/software", get(software_list_handler))
        .route("/api/system/software/", get(software_list_handler))
        .route("/api/system/software/{key}", get(software_list_key_handler))
        .route("/api/system/software/remove", post(software_remove_handler))
        .route(
            "/api/system/software/remove/",
            post(software_remove_handler),
        )
        .route(
            "/api/system/software/remove/{key}",
            post(software_remove_key_handler),
        )
        .route("/api/system/software/prune", post(software_prune_handler))
        .route("/api/system/software/prune/", post(software_prune_handler))
        .route(
            "/api/system/software/prune/{key}",
            post(software_prune_key_handler),
        )
}

// ── Query Logs ──────────────────────────────────────────────────────────────

pub async fn get_logs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/logs");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }
    let queries = state
        .recent_queries
        .read()
        .iter()
        .rev()
        .cloned()
        .collect::<Vec<_>>();
    Json(serde_json::json!({
        "ok": true,
        "count": queries.len(),
        "queries": queries
    }))
    .into_response()
}

pub async fn get_logs_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/logs");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }
    let queries = state
        .recent_queries
        .read()
        .iter()
        .rev()
        .cloned()
        .collect::<Vec<_>>();
    Json(serde_json::json!({
        "ok": true,
        "count": queries.len(),
        "queries": queries
    }))
    .into_response()
}

// ── Settings Handlers ───────────────────────────────────────────────────────

pub async fn get_blocking(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_blocking(&state, None, &headers).await
}

pub async fn get_blocking_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_blocking(&state, Some(&key), &headers).await
}

pub async fn handle_get_blocking(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/blocking");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" }))).into_response();
    }
    Json(serde_json::json!({ "ok": true, "blockingEnabled": state.blocking_enabled.load(Ordering::Relaxed) })).into_response()
}

pub async fn set_blocking(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_set_blocking(&state, None, &headers, payload).await
}

pub async fn set_blocking_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_set_blocking(&state, Some(&key), &headers, payload).await
}

pub async fn handle_set_blocking(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: BoolSetting,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/blocking");
    if !auth.is_admin() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "ok": false, "error": "Forbidden: Blocking can only be toggled with the Master Key" }))).into_response();
    }
    if let Err(e) = state
        .wal
        .set_flag("blocking", &state.blocking_enabled, payload.enabled)
    {
        return super::rules::persistence_error(e);
    }
    state.log_action(
        "blocking_toggled",
        if payload.enabled {
            "enabled"
        } else {
            "disabled"
        },
    );
    let peer_error = super::broadcast_peer_sync(
        headers,
        &state.config,
        reqwest::Method::POST,
        "/api/settings/blocking",
        Some(serde_json::json!({"enabled": payload.enabled})),
    )
    .await
    .err();
    Json(serde_json::json!({"peerError": peer_error, "ok": true, "blockingEnabled": payload.enabled })).into_response()
}

pub async fn get_facebook_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_get_facebook_block(&state, None, &headers).await
}

pub async fn get_facebook_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_facebook_block(&state, Some(&key), &headers).await
}

pub async fn handle_get_facebook_block(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/facebook-block");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" }))).into_response();
    }
    Json(serde_json::json!({ "ok": true, "blockFacebook": state.block_facebook.load(Ordering::Relaxed) })).into_response()
}

pub async fn set_facebook_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_set_facebook_block(&state, None, &headers, payload).await
}

pub async fn set_facebook_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_set_facebook_block(&state, Some(&key), &headers, payload).await
}

pub async fn handle_set_facebook_block(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: BoolSetting,
) -> Response {
    handle_toggle_instant_block(state, key, headers, payload).await
}

#[derive(serde::Deserialize)]
pub struct InstantShieldSourcesPayload {
    pub sources: String,
}

pub async fn get_instant_block(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_instant_block(&state, None, &headers).await
}

pub async fn get_instant_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_instant_block(&state, Some(&key), &headers).await
}

pub async fn handle_get_instant_block(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/instant-block");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" })),
        )
            .into_response();
    }
    let sources = state.instant_block_sources.read().join("\n");
    let sources_cnt = state.instant_block_sources.read().len();
    let rules_cnt =
        state.instant_block_domains.read().len() + state.instant_block_wildcards.read().len();
    let enabled = state.instant_block_enabled.load(Ordering::Relaxed);
    Json(serde_json::json!({
        "ok": true,
        "enabled": enabled,
        "sources": sources,
        "sourcesCount": sources_cnt,
        "rulesCount": rules_cnt,
    }))
    .into_response()
}

pub async fn toggle_instant_block(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_toggle_instant_block(&state, None, &headers, payload).await
}

pub async fn toggle_instant_block_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<BoolSetting>,
) -> Response {
    handle_toggle_instant_block(&state, Some(&key), &headers, payload).await
}

pub async fn handle_toggle_instant_block(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: BoolSetting,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/instant-block/toggle");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Instant Blocker can only be toggled with the Master Key" })),
        )
            .into_response();
    }
    {
        static INSTANT_SETTINGS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let _guard = INSTANT_SETTINGS.lock();
        if let Err(error) = state.wal.append_instant_block_state(payload.enabled) {
            return super::rules::persistence_error(error);
        }
        state
            .instant_block_enabled
            .store(payload.enabled, Ordering::Release);
        state
            .block_facebook
            .store(payload.enabled, Ordering::Release);
    }
    // Industrial-grade rule execution: Flush all caches immediately and reload feeds/rules
    // to prevent any collision between active/released rules and stale cache entries.
    state.flush_all_caches().await;
    state.trigger_background_feed_sync();

    state.log_action(
        "instant_block_toggled",
        if payload.enabled {
            "enabled"
        } else {
            "disabled"
        },
    );
    let peer_error = super::broadcast_peer_sync(
        headers,
        &state.config,
        reqwest::Method::POST,
        "/api/instant-block/toggle",
        Some(serde_json::json!({"enabled": payload.enabled})),
    )
    .await
    .err();
    Json(serde_json::json!({"peerError": peer_error, "ok": true, "enabled": payload.enabled }))
        .into_response()
}

pub async fn save_instant_block_sources(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<InstantShieldSourcesPayload>,
) -> Response {
    handle_save_instant_block_sources(&state, None, &headers, payload).await
}

pub async fn save_instant_block_sources_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<InstantShieldSourcesPayload>,
) -> Response {
    handle_save_instant_block_sources(&state, Some(&key), &headers, payload).await
}

pub async fn handle_save_instant_block_sources(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: InstantShieldSourcesPayload,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/instant-block/sources");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Instant Blocker sources can only be configured with the Master Key" })),
        )
            .into_response();
    }
    if payload.sources.len() > 256 * 1024 || payload.sources.lines().take(2049).count() > 2048 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"ok": false, "error": "Too many Instant Blocker sources"})),
        )
            .into_response();
    }
    let lines: Vec<String> = payload
        .sources
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let (sources_cnt, rules_cnt) = match state.compile_instant_blocklist(lines, true).await {
        Ok(counts) => counts,
        Err(error) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"ok": false, "error": error})),
            )
                .into_response();
        }
    };
    state.flush_all_caches().await;
    state.trigger_background_feed_sync();
    state.log_action(
        "instant_block_sources_updated",
        &format!("{} sources, {} rules compiled", sources_cnt, rules_cnt),
    );
    let peer_error = super::broadcast_peer_sync(
        headers,
        &state.config,
        reqwest::Method::POST,
        "/api/instant-block/sources",
        Some(serde_json::json!({"sources": payload.sources})),
    )
    .await
    .err();
    Json(serde_json::json!({
        "peerError": peer_error, "ok": true,
        "sourcesCount": sources_cnt,
        "rulesCount": rules_cnt,
    }))
    .into_response()
}

pub async fn sync_instant_block_sources(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_sync_instant_block_sources(&state, None, &headers).await
}

pub async fn sync_instant_block_sources_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_sync_instant_block_sources(&state, Some(&key), &headers).await
}

pub async fn handle_sync_instant_block_sources(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/instant-block/sync");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::json!({ "ok": false, "error": "Forbidden: Sync requires Master Key" }),
            ),
        )
            .into_response();
    }
    let current_sources = state.instant_block_sources.read().clone();
    let (sources_cnt, rules_cnt) = match state
        .compile_instant_blocklist(current_sources, false)
        .await
    {
        Ok(counts) => counts,
        Err(error) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"ok": false, "error": error})),
            )
                .into_response();
        }
    };
    state.flush_all_caches().await;
    state.trigger_background_feed_sync();
    Json(serde_json::json!({
        "ok": true,
        "sourcesCount": sources_cnt,
        "rulesCount": rules_cnt,
    }))
    .into_response()
}

pub async fn clear_instant_block_sources(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_clear_instant_block_sources(&state, None, &headers).await
}

pub async fn clear_instant_block_sources_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_instant_block_sources(&state, Some(&key), &headers).await
}

pub async fn handle_clear_instant_block_sources(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/instant-block/clear");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(
                serde_json::json!({ "ok": false, "error": "Forbidden: Clear requires Master Key" }),
            ),
        )
            .into_response();
    }
    if let Err(error) = state.wal.save_instant_block_sources(&[]) {
        return super::rules::persistence_error(error);
    }
    state.instant_block_sources.write().clear();
    state.instant_block_domains.write().clear();
    state.instant_block_wildcards.write().clear();
    state.flush_all_caches().await;
    state.trigger_background_feed_sync();
    state.log_action("instant_block_cleared", "admin");
    Json(serde_json::json!({
        "ok": true,
        "sourcesCount": 0,
        "rulesCount": 0,
    }))
    .into_response()
}

pub async fn reboot_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_system_reboot(&state, None, &headers).await
}

pub async fn reboot_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_system_reboot(&state, Some(&key), &headers).await
}

pub async fn handle_system_reboot(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/reboot");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Reboot requires Master Key" })),
        )
            .into_response();
    }

    let operation = match process_change() {
        Ok(guard) => guard,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"ok": false, "error": e})),
            )
                .into_response();
        }
    };
    state.log_action("system_reboot", "admin_api");
    state.flush_all_caches().await;
    if let Err(error) = state.wal.compact() {
        return super::rules::persistence_error(error);
    }

    crate::factory_reset::restart_after_response(operation);

    Json(serde_json::json!({
        "ok": true,
        "message": "System reboot initiated successfully. Engine restarting in 500ms.",
        "restarting": true
    }))
    .into_response()
}

pub async fn get_dns_mode(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_dns_mode(&state, None, &headers).await
}

pub async fn get_dns_mode_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_dns_mode(&state, Some(&key), &headers).await
}

pub async fn handle_get_dns_mode(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/dns-mode");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" }))).into_response();
    }
    let mode = if state.is_private_mode.load(Ordering::Relaxed) {
        "private"
    } else {
        "public"
    };
    Json(serde_json::json!({ "ok": true, "dnsMode": mode })).into_response()
}

pub async fn set_dns_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<ModeSetting>,
) -> Response {
    handle_set_dns_mode(&state, None, &headers, payload).await
}

pub async fn set_dns_mode_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<ModeSetting>,
) -> Response {
    handle_set_dns_mode(&state, Some(&key), &headers, payload).await
}

pub async fn handle_set_dns_mode(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: ModeSetting,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/dns-mode");
    if !auth.is_admin() {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "ok": false, "error": "Forbidden: DNS mode can only be toggled with the Master Key" }))).into_response();
    }
    let clean_mode = match crate::security::sanitizer::sanitize_mode(&payload.mode) {
        Ok(m) => m,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": err })),
            )
                .into_response();
        }
    };
    let is_private = clean_mode == "private";
    if let Err(e) = state
        .wal
        .set_flag("private", &state.is_private_mode, is_private)
    {
        return super::rules::persistence_error(e);
    }
    state.log_action("dns_mode_changed", &clean_mode);
    let peer_error = super::broadcast_peer_sync(
        headers,
        &state.config,
        reqwest::Method::POST,
        "/api/settings/dns-mode",
        Some(serde_json::json!({"mode": clean_mode})),
    )
    .await
    .err();
    Json(serde_json::json!({"peerError": peer_error, "ok": true, "dnsMode": clean_mode }))
        .into_response()
}

// ── Upstreams Handlers ──────────────────────────────────────────────────────

pub async fn get_ranked_upstreams(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_get_ranked_upstreams(&state, None, &headers).await
}

pub async fn get_ranked_upstreams_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_ranked_upstreams(&state, Some(&key), &headers).await
}

pub async fn handle_get_ranked_upstreams(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/upstreams/ranked");
    if !auth.is_view_or_admin() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "ok": false, "error": "Unauthorized: Master key or token required" }))).into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "upstreams": state.upstreams.snapshot()
    }))
    .into_response()
}

pub async fn sync_upstreams(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_sync_upstreams(&state, None, &headers).await
}

pub async fn sync_upstreams_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_sync_upstreams(&state, Some(&key), &headers).await
}

pub async fn handle_sync_upstreams(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/upstreams/sync");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    match state.upstreams.sync_and_rank().await {
        Ok(count) => {
            state.log_action(
                "upstreams_synced",
                &format!("Ranked top {} upstreams", count),
            );
            Json(serde_json::json!({ "ok": true, "ranked": count })).into_response()
        }
        Err(err) => {
            state.log_anomaly("upstream_sync_fail", &err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": err })),
            )
                .into_response()
        }
    }
}

// ── Controls, Tokens & Nuclear Wipe ─────────────────────────────────────────

pub async fn reset_circuit_breakers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_reset_cb(&state, None, &headers).await
}

pub async fn reset_circuit_breakers_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_reset_cb(&state, Some(&key), &headers).await
}

pub async fn handle_reset_cb(state: &AppState, key: Option<&str>, headers: &HeaderMap) -> Response {
    let auth = check_auth(state, key, headers, "/api/reset-cb");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    state.upstreams.reset_cb();
    state.log_action("cb_reset", "admin");
    Json(serde_json::json!({ "ok": true, "message": "Circuit breakers reset" })).into_response()
}

pub async fn clear_self_heal(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_clear_self_heal(&state, None, &headers).await
}

pub async fn clear_self_heal_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_self_heal(&state, Some(&key), &headers).await
}

pub async fn handle_clear_self_heal(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/self-heal");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    state.recent_actions.write().clear();
    state.recent_anomalies.write().clear();
    state.log_action("self_heal_cleared", "admin");
    Json(serde_json::json!({ "ok": true, "message": "Self-heal cleared" })).into_response()
}

pub async fn clear_incident(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_clear_incident(&state, None, &headers).await
}

pub async fn clear_incident_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_clear_incident(&state, Some(&key), &headers).await
}

pub async fn handle_clear_incident(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/incident");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    state.log_action("incident_cleared", "admin");
    Json(serde_json::json!({ "ok": true, "message": "Incident cleared" })).into_response()
}

pub async fn nuclear_wipe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<NuclearWipeReq>,
) -> Response {
    handle_nuclear_wipe(&state, None, &headers, payload).await
}

pub async fn nuclear_wipe_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<NuclearWipeReq>,
) -> Response {
    handle_nuclear_wipe(&state, Some(&key), &headers, payload).await
}

pub async fn handle_nuclear_wipe(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: NuclearWipeReq,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/nuclear-wipe");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    if payload.confirm.as_deref() != Some("NUCLEAR_WIPE_CONFIRMED") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Missing confirm phrase" })),
        )
            .into_response();
    }

    let operation = match process_change() {
        Ok(guard) => guard,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"ok": false, "error": e})),
            )
                .into_response();
        }
    };
    let is_peer_sync = headers.get("x-peer-sync").is_some_and(|value| value == "1");
    if !is_peer_sync {
        let mut expected = state.factory_reset_token.lock();
        let valid = expected.as_ref().is_some_and(|(token, expires)| {
            std::time::Instant::now() < *expires
                && payload.nuke_token.as_deref().is_some_and(|actual| {
                    crate::security::auth::constant_time_eq_str(token, actual)
                })
        });
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": "Missing, expired, or used reset token" })),
            ).into_response();
        }
        *expected = None;
    }

    // Keep the reset running if the browser closes before peers reply.
    let state = Arc::clone(state);
    let reset = tokio::spawn(async move {
        let db_path = state.config.db_path.clone();
        tokio::task::spawn_blocking(move || crate::factory_reset::schedule(&db_path))
            .await
            .map_err(std::io::Error::other)??;

        let peer_error = if is_peer_sync {
            None
        } else {
            schedule_fly_peer_resets(&state.config).await.err()
        };
        crate::factory_reset::restart_after_response(operation);
        Ok::<_, std::io::Error>(peer_error)
    });

    let peer_error = match reset
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result)
    {
        Ok(peer_error) => peer_error,
        Err(error) => {
            tracing::error!("[factory-reset] Could not record reset: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": "Could not record factory reset" })),
            )
                .into_response();
        }
    };

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "ok": true,
            "restarting": true,
            "message": "Factory reset scheduled. AmarDNS is restarting.",
            "peerError": peer_error,
            "machineId": std::env::var("FLY_MACHINE_ID").ok()
        })),
    )
        .into_response()
}

async fn schedule_fly_peer_resets(config: &crate::config::Config) -> Result<(), String> {
    super::broadcast_peer_sync(
        &HeaderMap::new(),
        config,
        reqwest::Method::POST,
        "/api/nuclear-wipe",
        Some(serde_json::json!({"confirm": "NUCLEAR_WIPE_CONFIRMED"})),
    )
    .await
    .map(|_| ())
}

pub async fn get_nuke_token(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_nuke_token(&state, None, &headers).await
}

pub async fn get_nuke_token_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_nuke_token(&state, Some(&key), &headers).await
}

pub async fn handle_get_nuke_token(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/nuke-token");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "ok": false, "error": "Forbidden: Master key required" })),
        )
            .into_response();
    }
    let mut bytes = [0u8; 32];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let token = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let expiry = std::time::Instant::now() + std::time::Duration::from_secs(300);
    *state.factory_reset_token.lock() = Some((token.clone(), expiry));
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "nukeToken": token,
            "expiresIn": "5m",
            "machineId": std::env::var("FLY_MACHINE_ID").ok()
        })),
    )
        .into_response()
}

fn parse_ttl(raw: &str) -> Option<u64> {
    let value = raw.trim().to_ascii_lowercase();
    let (number, multiplier) = match value.as_bytes().last()? {
        b's' => (&value[..value.len() - 1], 1),
        b'm' => (&value[..value.len() - 1], 60),
        b'h' => (&value[..value.len() - 1], 3600),
        b'd' => (&value[..value.len() - 1], 86400),
        b'w' => (&value[..value.len() - 1], 604800),
        _ => (value.as_str(), 1),
    };
    let seconds = number.parse::<u64>().ok()?.checked_mul(multiplier)?;
    (60..=u64::from(u32::MAX))
        .contains(&seconds)
        .then_some(seconds)
}

pub async fn get_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    handle_get_token(&state, None, &headers, params).await
}

pub async fn get_token_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    handle_get_token(&state, Some(&key), &headers, params).await
}

pub async fn handle_get_token(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    params: HashMap<String, String>,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/token");
    if !auth.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": "Forbidden: Tokens can only be generated with the Master Key"
            })),
        )
            .into_response();
    }

    let target_path = params.get("path").map(|s| s.as_str()).unwrap_or("/");
    let raw_ttl = params.get("ttl").map(|s| s.as_str()).unwrap_or("1d");
    let Some(ttl_seconds) = parse_ttl(raw_ttl) else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error":"Invalid token lifetime (minimum 60 seconds)"}))).into_response();
    };
    if !target_path.starts_with('/')
        || target_path.starts_with("//")
        || target_path.len() > 512
        || target_path.contains(['?', '#'])
        || target_path.parse::<http::uri::PathAndQuery>().is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error":"Expected an absolute application path"})),
        )
            .into_response();
    }
    let token = generate_hmac_token(&state.config.dns_token_secret, target_path, ttl_seconds);
    let full_path = match target_path {
        "/" | "/dashboard" => format!("/{token}"),
        "/dns-query" | "/resolve" => format!("{target_path}?token={token}"),
        path => format!("{}/{token}", path.trim_end_matches('/')),
    };

    Json(serde_json::json!({
        "ok": true,
        "token": token,
        "fullPath": full_path,
        "targetPath": target_path,
        "expiresIn": raw_ttl,
        "ttlSeconds": ttl_seconds,
        "role": "view_only"
    }))
    .into_response()
}

// ── Feature 4: Passive DNS Timeline ─────────────────────────────────────────

#[derive(Deserialize)]
pub struct DomainLookupParams {
    pub domain: Option<String>,
}

pub async fn passive_dns_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<DomainLookupParams>,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/passive-dns");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    handle_passive_dns(&state, params)
}

pub async fn passive_dns_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Query(params): Query<DomainLookupParams>,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/passive-dns");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    handle_passive_dns(&state, params)
}

fn handle_passive_dns(state: &AppState, params: DomainLookupParams) -> Response {
    let domain = params.domain.unwrap_or_default();
    if domain.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok":false,"error":"domain query parameter required"})),
        )
            .into_response();
    }
    let timeline = state.passive_dns.get_timeline(&domain);
    Json(serde_json::json!({
        "ok": true,
        "domain": domain,
        "observations": timeline.len(),
        "timeline": timeline,
        "totalObservations": state.passive_dns.total_observations.load(Ordering::Relaxed),
        "driftEvents": state.passive_dns.drift_events.load(Ordering::Relaxed),
        "trackedDomains": state.passive_dns.domain_count()
    }))
    .into_response()
}

pub async fn passive_dns_drifts_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/passive-dns/drifts");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let drifts = state.passive_dns.get_recent_drifts(50);
    Json(serde_json::json!({
        "ok": true,
        "driftCount": state.passive_dns.drift_events.load(Ordering::Relaxed),
        "recentDrifts": drifts
    }))
    .into_response()
}

pub async fn passive_dns_drifts_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/passive-dns/drifts");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let drifts = state.passive_dns.get_recent_drifts(50);
    Json(serde_json::json!({
        "ok": true,
        "driftCount": state.passive_dns.drift_events.load(Ordering::Relaxed),
        "recentDrifts": drifts
    }))
    .into_response()
}

// ── Feature 5: Canary Domain ─────────────────────────────────────────────────

pub async fn canary_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_canary(&state, None, &headers).await
}

pub async fn canary_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_canary(&state, Some(&key), &headers).await
}

pub async fn handle_canary(state: &AppState, key: Option<&str>, headers: &HeaderMap) -> Response {
    let auth = check_auth(state, key, headers, "/api/canary");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let hits = state.canary_hits.load(Ordering::Relaxed);
    Json(serde_json::json!({
        "ok": true,
        "canaryDomain": state.canary_domain,
        "hits": hits,
        "status": if hits > 0 { "leak_detected" } else { "clean" },
        "note": "Query this domain from a suspected device. If hits increases, that device is leaking DNS to AmarDNS bypassing your config."
    })).into_response()
}

// ── Feature 6: TTL Guard ─────────────────────────────────────────────────────

pub async fn get_ttl_guard(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_ttl_guard(&state, None, &headers).await
}

pub async fn get_ttl_guard_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_ttl_guard(&state, Some(&key), &headers).await
}

pub async fn handle_get_ttl_guard(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/ttl-guard");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "ttlGuardEnabled": state.ttl_guard_enabled.load(Ordering::Relaxed),
        "ttlGuardBlocks": state.metrics.ttl_guard_blocks.load(Ordering::Relaxed),
        "threshold": "5s with confirmed DGA pattern — legitimate dynamic TTLs (CDNs, VoIP) are fully allowed"
    })).into_response()
}

pub async fn set_ttl_guard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<BoolSetting>,
) -> Response {
    handle_set_ttl_guard(&state, None, &headers, body).await
}

pub async fn set_ttl_guard_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(body): Json<BoolSetting>,
) -> Response {
    handle_set_ttl_guard(&state, Some(&key), &headers, body).await
}

pub async fn handle_set_ttl_guard(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
    body: BoolSetting,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/settings/ttl-guard");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Admin key required"})),
        )
            .into_response();
    }
    if let Err(e) = state
        .wal
        .set_flag("ttl-guard", &state.ttl_guard_enabled, body.enabled)
    {
        return super::rules::persistence_error(e);
    }
    let peer_error = super::broadcast_peer_sync(
        headers,
        &state.config,
        reqwest::Method::POST,
        "/api/settings/ttl-guard",
        Some(serde_json::json!({"enabled": body.enabled})),
    )
    .await
    .err();
    Json(serde_json::json!({"peerError": peer_error,
        "ok": true,
        "ttlGuardEnabled": body.enabled,
        "message": if body.enabled { "TTL Guard enabled — fast-flux/DGA protection active" } else { "TTL Guard disabled" }
    })).into_response()
}

// ── Feature 8: SSE Real-Time Log Stream ──────────────────────────────────────

fn build_logs_stream(state: Arc<AppState>, key: Option<String>, headers: HeaderMap) -> Response {
    let mut rx = state.log_broadcaster.subscribe();
    let mut shutdown_rx = state.shutdown_rx.clone();

    let stream = async_stream::stream! {
        let hello = "data: {\"type\":\"connected\",\"server\":\"AmarDNS\"}\n\n";
        yield Ok::<bytes::Bytes, std::convert::Infallible>(bytes::Bytes::from(hello));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    let bye = "data: {\"type\":\"shutdown\",\"server\":\"AmarDNS\"}\n\n";
                    yield Ok::<bytes::Bytes, std::convert::Infallible>(bytes::Bytes::from(bye));
                    break;
                }
                msg = tokio::time::timeout(std::time::Duration::from_secs(25), rx.recv()) => {
                    match msg {
                        Ok(Ok(m)) => {
                            if !check_auth(&state, key.as_deref(), &headers, "/api/logs/stream").is_view_or_admin() { break; }
                            let sse = format!("data: {}\n\n", m);
                            yield Ok::<bytes::Bytes, std::convert::Infallible>(bytes::Bytes::from(sse));
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                            continue;
                        }
                        Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                        Err(_) => {
                            if !check_auth(&state, key.as_deref(), &headers, "/api/logs/stream").is_view_or_admin() { break; }
                            yield Ok::<bytes::Bytes, std::convert::Infallible>(bytes::Bytes::from(": keepalive\n\n"));
                        }
                    }
                }
            }
        }
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header("Cache-Control", "no-cache")
        .header("X-Accel-Buffering", "no")
        .body(axum::body::Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn logs_stream_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/logs/stream");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    build_logs_stream(state, None, headers)
}

pub async fn logs_stream_handler_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/logs/stream");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    build_logs_stream(state, Some(key), headers)
}

// ── Feature 11+13: Cache Stats & Volatile Domains ────────────────────────────

pub async fn cache_stats_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/cache/stats");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let (count, compressed_bytes, mb, capacity) = state.cache.get_stats();
    let ratio = state.cache.compression_ratio();
    Json(serde_json::json!({
        "ok": true,
        "entries": count,
        "capacityLimit": capacity,
        "compressedBytes": compressed_bytes,
        "compressedMb": mb,
        "compressionRatio": format!("{:.1}%", ratio),
        "engine": "zstd level-1",
        "trackedDomains": state.ttl_learner.domain_count()
    }))
    .into_response()
}

pub async fn cache_stats_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/cache/stats");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let (count, compressed_bytes, mb, capacity) = state.cache.get_stats();
    let ratio = state.cache.compression_ratio();
    Json(serde_json::json!({
        "ok": true,
        "entries": count,
        "capacityLimit": capacity,
        "compressedBytes": compressed_bytes,
        "compressedMb": mb,
        "compressionRatio": format!("{:.1}%", ratio),
        "engine": "zstd level-1",
        "trackedDomains": state.ttl_learner.domain_count()
    }))
    .into_response()
}

pub async fn volatile_domains_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/ttl/volatile");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let volatile = state.ttl_learner.volatile_domains(20);
    Json(serde_json::json!({
        "ok": true,
        "note": "Domains with shortest learned TTLs (most dynamic/CDN-heavy)",
        "count": volatile.len(),
        "domains": volatile
    }))
    .into_response()
}

pub async fn volatile_domains_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/ttl/volatile");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok":false,"error":"Unauthorized"})),
        )
            .into_response();
    }
    let volatile = state.ttl_learner.volatile_domains(20);
    Json(serde_json::json!({
        "ok": true,
        "note": "Domains with shortest learned TTLs (most dynamic/CDN-heavy)",
        "count": volatile.len(),
        "domains": volatile
    }))
    .into_response()
}

// ── In-Dashboard Self-Update & Rollback ──────────────────────────────────────

#[derive(Debug, Clone, serde::Deserialize, Default)]
pub struct SelfUpdateReq {
    pub version: Option<String>,
    pub tag: Option<String>,
}

pub async fn self_update_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Option<Json<SelfUpdateReq>>,
) -> Response {
    handle_self_update(&state, None, &headers, payload.map(|j| j.0)).await
}

pub async fn self_update_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<SelfUpdateReq>>,
) -> Response {
    handle_self_update(&state, Some(&key), &headers, payload.map(|j| j.0)).await
}

pub async fn self_update_check_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_self_update_check(&state, None, &headers).await
}

pub async fn self_update_check_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_self_update_check(&state, Some(&key), &headers).await
}

pub async fn self_update_releases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_self_update_releases(&state, None, &headers).await
}

pub async fn self_update_releases_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_self_update_releases(&state, Some(&key), &headers).await
}

pub async fn self_rollback_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_self_rollback(&state, None, &headers).await
}

pub async fn self_rollback_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_self_rollback(&state, Some(&key), &headers).await
}

pub(super) fn release_update_available(release: &serde_json::Value) -> bool {
    update_available_for_build(release, env!("CARGO_PKG_VERSION"), running_sha256())
}

fn update_available_for_build(
    release: &serde_json::Value,
    running_version: &str,
    running_digest: Option<&str>,
) -> bool {
    if release["assets"]
        .as_array()
        .and_then(|assets| signed_release_binary_name(assets, cfg!(target_arch = "aarch64")))
        .is_none()
    {
        return false;
    }
    let Some(latest) = release["tag_name"].as_str().and_then(release_version_tuple) else {
        return false;
    };
    let Some(current) = release_version_tuple(running_version) else {
        return false;
    };
    latest > current
        || (latest == current
            && release_asset_sha256(release, cfg!(target_arch = "aarch64"))
                .zip(running_digest)
                .is_some_and(|(latest, running)| !latest.eq_ignore_ascii_case(running)))
}

async fn handle_self_update_check(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/update/check");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }

    let client = match crate::http_client::builder()
        .https_only(true)
        .user_agent("AmarDNS")
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let current_version = env!("CARGO_PKG_VERSION");
    match fetch_release_metadata(&client, "/releases/latest").await {
        Ok(json) => {
            let tag = json["tag_name"].as_str().unwrap_or("unknown");
            let has_update = release_update_available(&json);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "current_version": current_version,
                    "running_build_tag": running_build_tag(),
                    "running_sha256": running_sha256(),
                    "latest_version": tag,
                    "update_available": has_update,
                    "running_software": active_software(),
                    "has_backup": backup_software().is_file(),
                    "local_binaries": list_software_binaries(),
                    "html_url": json["html_url"].as_str().unwrap_or("")
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn handle_self_update_releases(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/update/releases");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }

    match fetch_remote_releases().await {
        Ok(releases) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "current_version": format!("v{}", env!("CARGO_PKG_VERSION")),
                "total": releases.len(),
                "releases": releases,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

fn process_epoch() -> &'static str {
    static EPOCH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_string()
    });
    EPOCH.as_str()
}

async fn update_runtime(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, None, &headers, "/api/system/update/runtime").is_admin() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(serde_json::json!({
        "current_version": env!("CARGO_PKG_VERSION"),
        "running_build_tag": running_build_tag(),
        "running_sha256": running_sha256(),
        "process_epoch": process_epoch(),
    }))
    .into_response()
}

async fn handle_self_update(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: Option<SelfUpdateReq>,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/update");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin credentials required for self-update" })),
        )
            .into_response();
    }

    let target_ver = payload
        .as_ref()
        .and_then(|p| p.version.as_deref().or(p.tag.as_deref()));

    match perform_download_and_install(target_ver).await {
        Ok(installed) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": installed.message,
                "installed_version": installed.version,
                "installed_sha256": installed.sha256,
                "previous_epoch": process_epoch(),
                "restarting": true
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn handle_self_rollback(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/rollback");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin credentials required for rollback" })),
        )
            .into_response();
    }

    match perform_rollback().await {
        Ok(restored) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": restored.message,
                "installed_version": restored.version,
                "installed_sha256": restored.sha256,
                "previous_epoch": process_epoch(),
                "restarting": true
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": e
            })),
        )
            .into_response(),
    }
}

// ── Software Binary Management Handlers ──────────────────────────────────────

#[derive(Debug, Clone, serde::Deserialize, Default)]
pub struct SoftwareRemoveReq {
    pub target: Option<String>,
    pub file: Option<String>,
}

pub async fn software_list_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_software_list(&state, None, &headers).await
}

pub async fn software_list_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_software_list(&state, Some(&key), &headers).await
}

async fn handle_software_list(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/software");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }
    let binaries = list_software_binaries();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "running": active_software(),
            "fallback": backup_software(),
            "has_fallback": backup_software().is_file(),
            "count": binaries.len(),
            "binaries": binaries,
        })),
    )
        .into_response()
}

pub async fn software_remove_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    payload: Option<Json<SoftwareRemoveReq>>,
) -> Response {
    handle_software_remove(&state, None, &headers, payload.map(|j| j.0)).await
}

pub async fn software_remove_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<SoftwareRemoveReq>>,
) -> Response {
    handle_software_remove(&state, Some(&key), &headers, payload.map(|j| j.0)).await
}

async fn handle_software_remove(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
    payload: Option<SoftwareRemoveReq>,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/software/remove");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin credentials required" })),
        )
            .into_response();
    }

    let target = payload
        .as_ref()
        .and_then(|p| p.target.as_ref().or(p.file.as_ref()))
        .cloned()
        .unwrap_or_default();

    if target.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Missing 'target' or 'file' field" })),
        )
            .into_response();
    }

    match remove_software_binary(&target).await {
        Ok(msg) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "message": msg })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

pub async fn software_prune_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    handle_software_prune(&state, None, &headers).await
}

pub async fn software_prune_key_handler(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_software_prune(&state, Some(&key), &headers).await
}

async fn handle_software_prune(
    state: &Arc<AppState>,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/system/software/prune");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin credentials required" })),
        )
            .into_response();
    }

    match prune_software_binaries() {
        Ok(msg) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "message": msg })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

// ── Software & Binary Management Architecture ────────────────────────────────

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct SoftwareBinaryInfo {
    pub name: String,
    pub path: String,
    pub status: String,
    pub version: String,
    pub size_bytes: u64,
    pub size_mb: f64,
    pub modified_iso: String,
    pub age_str: String,
}

/// Scans local filesystems for all AmarDNS binaries, backups, and version archives.
pub fn list_software_binaries() -> Vec<SoftwareBinaryInfo> {
    let mut list = Vec::new();
    let current_pkg_version = format!("v{}", env!("CARGO_PKG_VERSION"));
    let mut seen_paths = std::collections::HashSet::new();

    // Scan root directory / (and fallback /data if present)
    for dir_str in &["/", "/data"] {
        let dir = std::path::Path::new(dir_str);
        if !dir.is_dir() {
            continue;
        }

        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let file_name = match path.file_name().and_then(|n| n.to_str()) {
                    Some(s) => s.to_string(),
                    None => continue,
                };

                // Only consider amardns binaries and backups
                let archive_version = file_name
                    .strip_prefix("amardns-")
                    .filter(|version| release_version_tuple(version).is_some());
                if !matches!(
                    file_name.as_str(),
                    "amardns" | "amardns.bak" | "amardns.download"
                ) && archive_version.is_none()
                {
                    continue;
                }

                if !path.is_file() {
                    continue;
                }

                let path_str = path.to_string_lossy().to_string();
                if seen_paths.contains(&path_str) {
                    continue;
                }
                seen_paths.insert(path_str.clone());

                let metadata = match std::fs::metadata(&path) {
                    Ok(m) => m,
                    Err(_) => continue,
                };

                let size_bytes = metadata.len();
                let size_mb = (size_bytes as f64 / 1_048_576.0 * 100.0).round() / 100.0;

                let (modified_iso, age_str) = match metadata.modified() {
                    Ok(time) => {
                        let duration = time
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default();
                        let secs = duration.as_secs();
                        let iso = match jiff::Timestamp::new(secs as i64, 0) {
                            Ok(dt) => dt.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
                            Err(_) => "unknown".to_string(),
                        };
                        let age = match time.elapsed() {
                            Ok(el) => {
                                let el_secs = el.as_secs();
                                if el_secs < 60 {
                                    format!("{}s ago", el_secs)
                                } else if el_secs < 3600 {
                                    format!("{}m ago", el_secs / 60)
                                } else if el_secs < 86400 {
                                    format!("{}h ago", el_secs / 3600)
                                } else {
                                    format!("{}d ago", el_secs / 86400)
                                }
                            }
                            Err(_) => "just now".to_string(),
                        };
                        (iso, age)
                    }
                    Err(_) => ("unknown".to_string(), "unknown".to_string()),
                };

                let (status, version) = if path == active_software() {
                    ("ACTIVE / RUNNING", current_pkg_version.clone())
                } else if file_name == "amardns.bak" {
                    ("BACKUP / FALLBACK", "backup".to_string())
                } else if let Some(version) = archive_version {
                    ("ARCHIVED", format!("v{}", version.trim_start_matches('v')))
                } else if file_name == "amardns" {
                    ("PERSISTENT", "persistent".to_string())
                } else {
                    ("STAGED / TEMP", "temp".to_string())
                };

                list.push(SoftwareBinaryInfo {
                    name: file_name,
                    path: path_str,
                    status: status.to_owned(),
                    version,
                    size_bytes,
                    size_mb,
                    modified_iso,
                    age_str,
                });
            }
        }
    }

    // Sort order: ACTIVE first, then BACKUP, then ARCHIVED by age
    list.sort_by(|a, b| {
        let rank = |status: &str| match status {
            "ACTIVE / RUNNING" => 0,
            "BACKUP / FALLBACK" => 1,
            "ARCHIVED" => 2,
            _ => 3,
        };
        let r_a = rank(&a.status);
        let r_b = rank(&b.status);
        if r_a != r_b {
            r_a.cmp(&r_b)
        } else {
            b.modified_iso.cmp(&a.modified_iso)
        }
    });

    list
}

/// Fallback / Rollback: restores /amardns.bak to /amardns, and archives
/// the current /amardns to /amardns-<version_number>.
static BINARY_CHANGE: std::sync::LazyLock<std::sync::Arc<tokio::sync::Mutex<()>>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Mutex::new(())));

fn ota_directory() -> &'static std::path::Path {
    let data = std::path::Path::new("/data");
    if data.is_dir() {
        data
    } else {
        std::path::Path::new("/")
    }
}

pub(super) fn active_software() -> std::path::PathBuf {
    std::env::current_exe().unwrap_or_else(|_| ota_directory().join("amardns"))
}

pub(super) fn backup_software() -> std::path::PathBuf {
    ota_directory().join("amardns.bak")
}

pub(super) fn process_change() -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
    BINARY_CHANGE
        .clone()
        .try_lock_owned()
        .map_err(|_| "Another binary or restart operation is in progress".into())
}

fn binary_change() -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
    if std::env::var("DISABLE_IN_PLACE_UPDATES")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Err("In-place software changes are disabled for this deployment".into());
    }
    process_change()
}

fn signature_path(path: &std::path::Path, pending: bool) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(if pending { ".sig.pending" } else { ".sig" });
    name.into()
}

fn read_bounded_file(path: &std::path::Path, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut data = Vec::new();
    if !std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= limit as u64) {
        return Err(format!("Missing or invalid file {}", path.display()));
    }
    let file =
        std::fs::File::open(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
    {
        return Err(format!("Invalid software file {}", path.display()));
    }
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > limit {
        return Err(format!(
            "Software file exceeds size limit: {}",
            path.display()
        ));
    }
    Ok(data)
}

fn signed_binary(path: &std::path::Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    signed_binary_with_key(path, None)
}

fn signed_binary_with_key(
    path: &std::path::Path,
    key: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let bytes = read_bounded_file(path, MAX_RELEASE_BINARY_BYTES)?;
    let digest = sha256_hex(&bytes);
    for pending in [false, true] {
        if let Ok(signature) =
            read_bounded_file(&signature_path(path, pending), MAX_RELEASE_SIGNATURE_BYTES)
            && verify_release_signature(&bytes, &digest, &signature, key).is_ok()
        {
            return Ok((bytes, signature));
        }
    }
    Err(format!(
        "No matching release signature for {}",
        path.display()
    ))
}

fn sync_directory(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    std::fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}

// At every crash boundary the active executable matches either its current or pending signature.
fn install_signed_pair(path: &std::path::Path, bytes: &[u8], sig: &[u8]) -> Result<(), String> {
    install_signed_pair_with_key(path, bytes, sig, None)
}

fn install_signed_pair_with_key(
    path: &std::path::Path,
    bytes: &[u8],
    sig: &[u8],
    key: Option<&[u8]>,
) -> Result<(), String> {
    verify_release_signature(bytes, &sha256_hex(bytes), sig, key)?;
    let dir = path.parent().ok_or("Invalid binary destination")?;
    let signature = signature_path(path, false);
    let pending = signature_path(path, true);
    if pending.exists() && path.is_file() {
        let (old, previous_signature) = signed_binary_with_key(path, key)?;
        drop(old);
        let recovery =
            StagedBinary(dir.join(format!(".amardns-receipt-{}", unique_stage_suffix())));
        stage_binary_file(&recovery.0, &previous_signature, false)?;
        std::fs::rename(&recovery.0, &signature).map_err(|e| e.to_string())?;
        sync_directory(dir)?;
    }
    let staged = StagedBinary(dir.join(format!(".amardns-install-{}", unique_stage_suffix())));
    let receipt = StagedBinary(dir.join(format!(".amardns-signature-{}", unique_stage_suffix())));
    stage_binary_file(&staged.0, bytes, true)?;
    stage_binary_file(&receipt.0, sig, false)?;
    std::fs::rename(&receipt.0, &pending).map_err(|e| e.to_string())?;
    sync_directory(dir)?;
    std::fs::rename(&staged.0, path).map_err(|e| e.to_string())?;
    sync_directory(dir)?;
    std::fs::rename(&pending, &signature).map_err(|e| e.to_string())?;
    sync_directory(dir)
}

fn archive_name(name: &str) -> bool {
    name.strip_prefix("amardns-")
        .is_some_and(|version| release_version_tuple(version).is_some())
}

fn recovery_candidates(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut candidates: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_file())
                && e.file_name().to_str().is_some_and(archive_name)
        })
        .map(|e| e.path())
        .collect();
    candidates.sort_by_key(|p| std::cmp::Reverse(p.metadata().and_then(|m| m.modified()).ok()));
    let backup = dir.join("amardns.bak");
    if backup.is_file() {
        candidates.insert(0, backup);
    }
    candidates
}

pub async fn perform_rollback() -> Result<InstalledUpdate, String> {
    let operation = binary_change()?;
    let dir = ota_directory();
    let target = dir.join("amardns");
    let db_path = crate::config::Config::from_env().db_path;
    let candidates = recovery_candidates(dir).into_iter().chain(
        (dir != std::path::Path::new("/"))
            .then(|| recovery_candidates(std::path::Path::new("/")))
            .into_iter()
            .flatten(),
    );
    let mut reason = "No different signed rollback candidate is available".to_owned();
    let mut selected = None;
    for candidate in candidates {
        let Ok((bytes, signature)) = signed_binary(&candidate) else {
            continue;
        };
        if running_sha256() == Some(sha256_hex(&bytes).as_str()) {
            continue;
        }
        let staged = StagedBinary(dir.join(format!(".amardns-probe-{}", unique_stage_suffix())));
        stage_binary_file(&staged.0, &bytes, true)?;
        match probe_installed_version(&staged.0, &db_path).await {
            Ok(version) => {
                selected = Some((bytes, signature, version));
                break;
            }
            Err(error) => reason = error,
        }
    }
    let (bytes, signature, version) = selected.ok_or(reason)?;
    if let Ok((old, receipt)) = signed_binary(&active_software()) {
        let archive = dir.join(format!("amardns-{}", env!("CARGO_PKG_VERSION")));
        install_signed_pair(&archive, &old, &receipt)?;
    }
    install_signed_pair(&target, &bytes, &signature)?;
    restart_installed(target, operation);
    Ok(InstalledUpdate {
        version,
        sha256: sha256_hex(&bytes),
        message: "Signed rollback installed; restarting".into(),
    })
}

fn software_path(input: &str) -> Result<std::path::PathBuf, String> {
    use std::path::{Component, Path};
    if input.is_empty() {
        return Err("Specify binary to remove".into());
    }
    let path = Path::new(input);
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("Security restriction: path traversal".into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid software name")?;
    if name != "amardns.bak" && !archive_name(name) && name != "amardns.download" {
        return Err("Security restriction: only a backup or version archive may be deleted".into());
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(ota_directory());
    if dir != Path::new("/") && dir != Path::new("/data") {
        return Err("Security restriction: unsupported software directory".into());
    }
    Ok(dir.join(name))
}

fn delete_archive(path: &std::path::Path) -> Result<(), String> {
    std::fs::remove_file(path).map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
    for pending in [false, true] {
        if let Err(e) = std::fs::remove_file(signature_path(path, pending))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.to_string());
        }
    }
    sync_directory(path.parent().ok_or("Invalid software path")?)
}

pub async fn remove_software_binary(target_name: &str) -> Result<String, String> {
    let target = software_path(target_name.trim())?;
    let _operation = binary_change()?;
    if target == active_software() {
        return Err("The running executable cannot be deleted".into());
    }
    delete_archive(&target)?;
    Ok(format!("Removed {}", target.display()))
}

pub fn prune_software_binaries() -> Result<String, String> {
    let _operation = binary_change()?;
    let active = active_software();
    let mut count = 0;
    for dir in [std::path::Path::new("/"), std::path::Path::new("/data")] {
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.file_type().is_ok_and(|t| t.is_file())
                && entry.path() != active
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| archive_name(n) || n == "amardns.download")
            {
                delete_archive(&entry.path())?;
                count += 1;
            }
        }
    }
    Ok(format!("Pruned {count} archived binaries"))
}

/// Remote release item from GitHub repository releases API.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct RemoteReleaseInfo {
    pub tag: String,
    pub name: String,
    pub published_at: String,
    pub relative_age: String,
    pub prerelease: bool,
    pub is_current: bool,
    pub has_binary: bool,
    pub html_url: String,
}

fn format_relative_time_str(rfc3339_str: &str) -> String {
    if let Ok(dt) = rfc3339_str.parse::<jiff::Timestamp>() {
        let secs = jiff::Timestamp::now().as_second() - dt.as_second();
        if secs < 60 {
            "just now".to_string()
        } else if secs < 3600 {
            format!("{}m ago", secs / 60)
        } else if secs < 86400 {
            format!("{}h ago", secs / 3600)
        } else if secs < 2592000 {
            format!("{}d ago", secs / 86400)
        } else {
            format!("{}mo ago", secs / 2592000)
        }
    } else {
        "unknown".to_string()
    }
}

fn release_version_tuple(tag: &str) -> Option<(u64, u64, u64)> {
    let tag = tag.strip_prefix('v').unwrap_or(tag);
    let core = if let Some((core, suffix)) = tag.split_once('-') {
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        {
            return None;
        }
        core
    } else {
        tag
    };
    if !core.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let mut parts = core.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

const GITHUB_RELEASE_API: &str = "https://api.github.com/repos/0abir/amardns";
const GITHUB_RELEASE_FILES: &str = "https://github.com/0abir/amardns/releases";
const DEFAULT_RELEASE_CDN: &str = "https://cdn.amardns.workers.dev";

fn release_cdn_url(base: &str, path: &str) -> Result<reqwest::Url, String> {
    let base = reqwest::Url::parse(base.trim()).map_err(|error| error.to_string())?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(
            "AMARDNS_RELEASE_CDN must be an HTTPS base URL without credentials, query, or fragment"
                .into(),
        );
    }
    reqwest::Url::parse(&format!("{}{path}", base.as_str().trim_end_matches('/')))
        .map_err(|error| error.to_string())
}

async fn get_release_bytes(
    client: &reqwest::Client,
    url: reqwest::Url,
    max_bytes: usize,
) -> Result<bytes::Bytes, (Option<StatusCode>, String)> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| (error.status(), error.to_string()))?;
    response
        .error_for_status_ref()
        .map_err(|error| (error.status(), error.to_string()))?;

    let mut data = bytes::BytesMut::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| (error.status(), error.to_string()))?
    {
        if chunk.len() > max_bytes - data.len() {
            return Err((
                None,
                "Release response exceeds the download size limit".into(),
            ));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data.freeze())
}

async fn fetch_release_with_fallback(
    client: &reqwest::Client,
    github: reqwest::Url,
    cdn: impl FnOnce() -> Result<reqwest::Url, String>,
    max_bytes: usize,
) -> Result<bytes::Bytes, String> {
    match get_release_bytes(client, github, max_bytes).await {
        Ok(data) => Ok(data),
        Err((Some(StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS), github_error)) => {
            let url = cdn().map_err(|error| {
                format!("GitHub request failed: {github_error}; invalid release CDN URL: {error}")
            })?;
            get_release_bytes(client, url, max_bytes)
                .await
                .map_err(|(_, error)| {
                    format!(
                        "GitHub request failed: {github_error}; release CDN request failed: {error}"
                    )
                })
        }
        Err((_, error)) => Err(format!("GitHub request failed: {error}")),
    }
}

async fn fetch_release_bytes(
    client: &reqwest::Client,
    path: &str,
    origin: &str,
    max_bytes: usize,
) -> Result<bytes::Bytes, String> {
    let github =
        reqwest::Url::parse(&format!("{origin}{path}")).map_err(|error| error.to_string())?;
    fetch_release_with_fallback(
        client,
        github,
        || {
            let base = std::env::var("AMARDNS_RELEASE_CDN")
                .ok()
                .filter(|base| !base.trim().is_empty());
            release_cdn_url(base.as_deref().unwrap_or(DEFAULT_RELEASE_CDN), path)
        },
        max_bytes,
    )
    .await
}

pub(crate) async fn fetch_release_metadata(
    client: &reqwest::Client,
    path: &str,
) -> Result<serde_json::Value, String> {
    type CachedMetadata =
        tokio::sync::Mutex<Option<(std::time::Instant, Result<serde_json::Value, String>)>>;
    static LATEST: CachedMetadata = tokio::sync::Mutex::const_new(None);
    static HISTORY: CachedMetadata = tokio::sync::Mutex::const_new(None);

    let cache = match path {
        "/releases/latest" => &LATEST,
        "/releases?per_page=100" => &HISTORY,
        _ => return request_release_metadata(client, path).await,
    };
    let mut entry = cache.lock().await;
    if let Some((expires, result)) = entry.as_ref()
        && std::time::Instant::now() < *expires
    {
        return result.clone();
    }
    let result = request_release_metadata(client, path).await;
    let ttl = std::time::Duration::from_secs(if result.is_ok() { 300 } else { 60 });
    *entry = Some((std::time::Instant::now() + ttl, result.clone()));
    result
}

async fn request_release_metadata(
    client: &reqwest::Client,
    path: &str,
) -> Result<serde_json::Value, String> {
    let data = fetch_release_bytes(client, path, GITHUB_RELEASE_API, 16 * 1024 * 1024).await?;
    let metadata: serde_json::Value = serde_json::from_slice(&data)
        .map_err(|error| format!("Invalid release metadata: {error}"))?;
    if path.starts_with("/releases?") {
        if !metadata.is_array() {
            return Err("Expected a list of releases".into());
        }
    } else if metadata["tag_name"].as_str().is_none() {
        return Err("Release metadata has no tag name".into());
    }
    Ok(metadata)
}

pub async fn fetch_remote_releases() -> Result<Vec<RemoteReleaseInfo>, String> {
    let client = crate::http_client::builder()
        .https_only(true)
        .user_agent("AmarDNS")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let releases_json = fetch_release_metadata(&client, "/releases?per_page=100").await?;
    let releases_json = releases_json
        .as_array()
        .ok_or("Expected a list of releases")?;

    let is_arm64 = std::env::consts::ARCH == "aarch64";
    let running_tag = running_build_tag();
    let running_digest = running_sha256();
    let mut results = Vec::new();

    for rel in releases_json {
        let tag = rel["tag_name"].as_str().unwrap_or("").to_string();
        if tag.is_empty() {
            continue;
        }
        let name = rel["name"].as_str().unwrap_or(&tag).to_string();
        let pub_at = rel["published_at"].as_str().unwrap_or("").to_string();
        let relative_age = format_relative_time_str(&pub_at);
        let prerelease = rel["prerelease"].as_bool().unwrap_or(false);
        let html_url = rel["html_url"].as_str().unwrap_or("").to_string();

        let assets = rel["assets"].as_array();
        let has_binary = assets
            .and_then(|assets| signed_release_binary_name(assets, is_arm64))
            .is_some();
        let tag_matches = running_tag.map_or_else(
            || tag == format!("v{}", env!("CARGO_PKG_VERSION")),
            |running| running == tag,
        );
        let is_current = tag_matches
            && running_digest.is_some()
            && release_asset_sha256(rel, is_arm64) == running_digest;

        results.push(RemoteReleaseInfo {
            tag,
            name,
            published_at: pub_at,
            relative_age,
            prerelease,
            is_current,
            has_binary,
            html_url,
        });
    }

    Ok(results)
}

/// Official AmarDNS release signing public key (Ed25519, 32 bytes).
pub const AMARDNS_RELEASE_ED25519_PUBKEY_HEX: &str =
    "48302a6980147c780c43deb9dde29bdba3ab7c8b0cd63bdd46ec1a7c4fd66fdd";

/// Verifies Ed25519 release signature over binary bytes or SHA256 digest
pub fn verify_release_signature(
    bin_bytes: &[u8],
    actual_sha: &str,
    sig_raw: &[u8],
    override_pubkey: Option<&[u8]>,
) -> Result<(), String> {
    let pubkey_bytes = if let Some(pk) = override_pubkey {
        pk.to_vec()
    } else if let Ok(custom_hex) = std::env::var("AMARDNS_RELEASE_PUBKEY") {
        crate::dns::dnssec::hex_decode(&custom_hex)
            .map_err(|e| format!("Invalid AMARDNS_RELEASE_PUBKEY hex: {}", e))?
    } else {
        crate::dns::dnssec::hex_decode(AMARDNS_RELEASE_ED25519_PUBKEY_HEX)
            .map_err(|e| format!("Invalid embedded release pubkey hex: {}", e))?
    };

    if pubkey_bytes.len() != 32 {
        return Err("Invalid Ed25519 public key length (expected 32 bytes)".to_string());
    }

    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    let sig_bytes = if sig_raw.len() == 64 {
        sig_raw.to_vec()
    } else if let Ok(s) = std::str::from_utf8(sig_raw) {
        let trimmed = s.trim();
        if let Ok(b) = crate::dns::dnssec::hex_decode(trimmed) {
            b
        } else if let Ok(b) = STANDARD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        {
            b
        } else if let Ok(b) = crate::server::base64::b64url_decode(trimmed) {
            b
        } else {
            return Err(
                "Malformed Ed25519 signature format (must be 64 raw bytes, hex, or base64)"
                    .to_string(),
            );
        }
    } else {
        return Err("Malformed Ed25519 signature bytes".to_string());
    };

    if sig_bytes.len() != 64 {
        return Err(format!(
            "Invalid Ed25519 signature length (expected 64 bytes, got {})",
            sig_bytes.len()
        ));
    }

    let peer_public_key =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pubkey_bytes);

    // Verify signature over the raw binary bytes, or over the 64-char lowercase SHA256 hex string
    if peer_public_key.verify(bin_bytes, &sig_bytes).is_ok()
        || (peer_public_key
            .verify(actual_sha.as_bytes(), &sig_bytes)
            .is_ok()
            && actual_sha == sha256_hex(bin_bytes))
    {
        Ok(())
    } else {
        Err("Security alert: Ed25519 cryptographic signature verification failed! Untrusted binary.".to_string())
    }
}

fn release_binary_name(assets: &[serde_json::Value], arm64: bool) -> Option<&'static str> {
    binary_variants(arm64).into_iter().find(|name| {
        let checksum = format!("{name}.sha256");
        assets.iter().any(|asset| asset["name"] == *name)
            && assets.iter().any(|asset| asset["name"] == checksum)
    })
}

fn binary_variants(arm64: bool) -> [&'static str; 2] {
    if arm64 {
        ["amardns-arm64", "amardns-linux-arm64"]
    } else {
        ["amardns", "amardns-linux-amd64"]
    }
}

fn signed_release_binary_name(assets: &[serde_json::Value], arm64: bool) -> Option<&'static str> {
    binary_variants(arm64).into_iter().find(|name| {
        [
            name.to_string(),
            format!("{name}.sha256"),
            format!("{name}.sig"),
        ]
        .iter()
        .all(|required| {
            assets
                .iter()
                .any(|asset| asset["name"].as_str() == Some(required))
        })
    })
}

const MAX_RELEASE_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_RELEASE_SIGNATURE_BYTES: usize = 4096;

const BUILD_HISTORY_LIMIT: usize = 16;

#[derive(serde::Deserialize, serde::Serialize)]
struct InstalledBuild {
    tag: String,
    sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn release_asset_sha256(release: &serde_json::Value, arm64: bool) -> Option<&str> {
    let assets = release["assets"].as_array()?;
    let name =
        signed_release_binary_name(assets, arm64).or_else(|| release_binary_name(assets, arm64))?;
    let digest = assets.iter().find(|asset| asset["name"] == name)?["digest"]
        .as_str()?
        .strip_prefix("sha256:")?;
    (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(digest)
}

fn build_history_path() -> &'static std::path::Path {
    let data = std::path::Path::new("/data");
    std::path::Path::new(if data.is_dir() {
        "/data/amardns-builds.json"
    } else {
        "/.amardns-builds.json"
    })
}

fn read_build_history(path: &std::path::Path) -> Vec<InstalledBuild> {
    use std::io::Read;
    let mut bytes = Vec::new();
    if std::fs::File::open(path)
        .and_then(|file| file.take(16 * 1024).read_to_end(&mut bytes))
        .is_err()
    {
        return Vec::new();
    }
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn build_tag_for_digest(path: &std::path::Path, digest: &str) -> Option<String> {
    read_build_history(path)
        .into_iter()
        .find(|entry| entry.sha256 == digest)
        .map(|entry| entry.tag)
}

fn remember_build(path: &std::path::Path, tag: &str, sha256: &str) -> Result<(), String> {
    let mut history = read_build_history(path);
    history.retain(|entry| entry.sha256 != sha256);
    history.truncate(BUILD_HISTORY_LIMIT - 1);
    history.insert(
        0,
        InstalledBuild {
            tag: tag.into(),
            sha256: sha256.into(),
        },
    );
    let bytes = serde_json::to_vec(&history).map_err(|error| error.to_string())?;
    let staged = StagedBinary(path.with_extension(format!("stage-{}", unique_stage_suffix())));
    stage_binary_file(&staged.0, &bytes, false)?;
    std::fs::rename(&staged.0, path).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().unwrap_or_else(|| std::path::Path::new(".")))
        .and_then(|file| file.sync_all())
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn running_sha256() -> Option<&'static str> {
    static DIGEST: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    DIGEST
        .get_or_init(|| {
            use std::io::Read;
            // Linux exposes the running inode even while an OTA update renames its on-disk path.
            #[cfg(target_os = "linux")]
            let path = std::path::PathBuf::from("/proc/self/exe");
            #[cfg(not(target_os = "linux"))]
            let path = std::env::current_exe().ok()?;
            let mut file = std::fs::File::open(path)
                .ok()?
                .take(MAX_RELEASE_BINARY_BYTES as u64 + 1);
            let mut context = ring::digest::Context::new(&ring::digest::SHA256);
            let mut buffer = [0; 16 * 1024];
            let mut length = 0;
            loop {
                let read = file.read(&mut buffer).ok()?;
                if read == 0 {
                    break;
                }
                length += read;
                if length > MAX_RELEASE_BINARY_BYTES {
                    return None;
                }
                context.update(&buffer[..read]);
            }
            Some(
                context
                    .finish()
                    .as_ref()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
            )
        })
        .as_deref()
}

fn running_build_tag() -> Option<&'static str> {
    static TAG: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    TAG.get_or_init(|| build_tag_for_digest(build_history_path(), running_sha256()?))
        .as_deref()
}

#[doc(hidden)]
pub fn verify_persistent_binary(path: &std::path::Path) -> Result<(), String> {
    signed_binary(path).map(|_| ())
}

struct StagedBinary(std::path::PathBuf);

impl Drop for StagedBinary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_stage_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

/// Probe only an executable whose detached release signature has already been verified.
pub async fn probe_installed_version(
    path: &std::path::Path,
    db_path: &str,
) -> Result<String, String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(path)
            .arg("--verify")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Binary pre-flight timed out".to_string())?
    .map_err(|error| format!("Binary pre-flight failed: {error}"))?;
    if !output.status.success() {
        return Err(format!("Binary pre-flight exited with {}", output.status));
    }
    parse_binary_preflight(&String::from_utf8_lossy(&output.stdout), db_path)
}

fn parse_binary_preflight(output: &str, db_path: &str) -> Result<String, String> {
    let line = output
        .trim()
        .strip_prefix("AMARDNS_OK:")
        .ok_or("Invalid binary preflight result")?;
    let (description, version) = line
        .rsplit_once("(v")
        .ok_or("Missing embedded binary version")?;
    let version = version
        .strip_suffix(')')
        .filter(|value| release_version_tuple(value).is_some())
        .ok_or("Invalid embedded binary version")?;
    if !db_path.is_empty()
        && db_path != ":memory:"
        && !description.split_whitespace().any(|field| field == "wal=2")
    {
        return Err("This release cannot read the current policy WAL. Select a signed wal=2 build, or restore a pre-upgrade backup into a separate deployment for an older release.".into());
    }
    Ok(version.to_owned())
}

fn stage_binary_file(path: &std::path::Path, bytes: &[u8], executable: bool) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if executable { 0o755 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    let mut file = options
        .open(path)
        .map_err(|error| format!("Cannot stage {}: {error}", path.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(format!("Cannot write {}: {error}", path.display()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct InstalledUpdate {
    pub message: String,
    pub version: String,
    pub sha256: String,
}

/// Download, verify, and install binary (latest or specific target version) to /amardns, backing up current to /amardns.bak.
pub async fn perform_download_and_install(
    target_version: Option<&str>,
) -> Result<InstalledUpdate, String> {
    let operation = binary_change()?;

    let client = crate::http_client::builder()
        .https_only(true)
        .user_agent("AmarDNS")
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let path = match target_version.map(str::trim) {
        Some(tag) if !tag.is_empty() && !tag.eq_ignore_ascii_case("latest") => {
            if !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                return Err("Security restriction: invalid characters in version tag. Only alphanumeric, '.', '-', and '_' are permitted.".into());
            }
            let version = tag.strip_prefix('v').unwrap_or(tag);
            format!("/releases/tags/v{version}")
        }
        _ => "/releases/latest".to_string(),
    };
    let release_json = fetch_release_metadata(&client, &path).await?;
    let tag_name = release_json["tag_name"]
        .as_str()
        .filter(|tag| {
            tag.starts_with('v')
                && tag
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
        .ok_or("Invalid or missing release tag")?;
    if path.starts_with("/releases/tags/") && !path.ends_with(&format!("/{tag_name}")) {
        return Err("Release metadata returned a different tag than requested".into());
    }
    let assets = release_json["assets"]
        .as_array()
        .ok_or_else(|| "No assets attached to release".to_string())?;

    let name = signed_release_binary_name(assets, cfg!(target_arch = "aarch64"))
        .or_else(|| release_binary_name(assets, cfg!(target_arch = "aarch64")))
        .ok_or_else(|| format!("Release {tag_name} has no compatible binary and checksum"))?;
    let expected_sig_name = format!("{name}.sig");
    let has_signature = assets
        .iter()
        .any(|asset| asset["name"] == expected_sig_name);
    if !has_signature {
        return Err(format!(
            "Update refused: release is missing {expected_sig_name}"
        ));
    }

    let bin_bytes = fetch_release_bytes(
        &client,
        &format!("/download/{tag_name}/{name}"),
        GITHUB_RELEASE_FILES,
        MAX_RELEASE_BINARY_BYTES,
    )
    .await?;

    if bin_bytes.len() < 500_000 {
        return Err(format!(
            "Downloaded file is too small ({} bytes) to be a valid binary",
            bin_bytes.len()
        ));
    }

    let sha_name = format!("{name}.sha256");
    let sha_bytes = fetch_release_bytes(
        &client,
        &format!("/download/{tag_name}/{sha_name}"),
        GITHUB_RELEASE_FILES,
        4096,
    )
    .await?;
    let sha_text = std::str::from_utf8(&sha_bytes).map_err(|error| error.to_string())?;
    let expected_sha = sha_text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    if expected_sha.len() != 64 {
        return Err("Security violation: Malformed SHA256 checksum asset.".to_string());
    }

    let actual_sha = sha256_hex(&bin_bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "Security alert: SHA256 checksum verification failed! Expected {}, got {}",
            expected_sha, actual_sha
        ));
    }
    tracing::info!(
        "[update] Cryptographic SHA256 checksum verified: {}",
        actual_sha
    );

    let signature = fetch_release_bytes(
        &client,
        &format!("/download/{tag_name}/{expected_sig_name}"),
        GITHUB_RELEASE_FILES,
        MAX_RELEASE_SIGNATURE_BYTES,
    )
    .await?;
    verify_release_signature(&bin_bytes, &actual_sha, &signature, None)?;
    let dir = ota_directory();
    let target = dir.join("amardns");
    let staged = StagedBinary(dir.join(format!(".amardns-preflight-{}", unique_stage_suffix())));
    stage_binary_file(&staged.0, &bin_bytes, true)?;
    let installed_version =
        probe_installed_version(&staged.0, &crate::config::Config::from_env().db_path).await?;
    let base_version = release_version_tuple(tag_name).ok_or("Invalid release tag version")?;
    if Some(base_version) != release_version_tuple(&installed_version) {
        return Err("Release tag and embedded binary version differ".into());
    }

    let running = active_software();
    let running_digest =
        running_sha256().ok_or("Cannot identify the running binary for update rotation")?;
    if running_digest != actual_sha {
        let old = match signed_binary(&running) {
            Ok(pair) if sha256_hex(&pair.0) == running_digest => Some(pair),
            _ => {
                // A base image may have no detached signature. Obtain the published receipt
                // and require it to authenticate the executable currently running.
                let stable_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
                let previous_tag = running_build_tag().unwrap_or(&stable_tag);
                let receipt = fetch_release_bytes(
                    &client,
                    &format!("/download/{previous_tag}/{name}.sig"),
                    GITHUB_RELEASE_FILES,
                    MAX_RELEASE_SIGNATURE_BYTES,
                )
                .await;
                let path = if cfg!(target_os = "linux") {
                    std::path::Path::new("/proc/self/exe")
                } else {
                    &running
                };
                match (receipt, read_bounded_file(path, MAX_RELEASE_BINARY_BYTES)) {
                    (Ok(sig), Ok(old))
                        if verify_release_signature(&old, &sha256_hex(&old), &sig, None)
                            .is_ok() =>
                    {
                        Some((old, sig.to_vec()))
                    }
                    _ => None,
                }
            }
        };
        if let Some((bytes, sig)) = old {
            install_signed_pair(&backup_software(), &bytes, &sig)?;
        } else if running == target {
            return Err(
                "Cannot rotate the active binary without a verified rollback receipt".into(),
            );
        } else {
            tracing::warn!(
                "Prior release has no matching signature; retaining the base image for recovery"
            );
        }
    }
    install_signed_pair(&target, &bin_bytes, &signature)?;
    let _ = running_build_tag();
    if let Err(error) = remember_build(build_history_path(), tag_name, &actual_sha) {
        tracing::warn!(%error, "Could not save the installed release label");
    }
    restart_installed(target, operation);
    Ok(InstalledUpdate {
        message: format!("Installed {tag_name}. In-place restart triggered."),
        version: installed_version,
        sha256: actual_sha,
    })
}

fn restart_installed(target: std::path::PathBuf, operation: tokio::sync::OwnedMutexGuard<()>) {
    tokio::spawn(async move {
        let _operation = operation;
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let error = std::process::Command::new(&target)
                .args(std::env::args_os().skip(1))
                .env("AMARDNS_EXEC_GUARD", "1")
                .exec();
            tracing::error!(%error, target = %target.display(), "Could not restart signed release");
        }
        std::process::exit(1);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_version_successor_uses_signed_assets_and_the_running_digest() {
        let name = binary_variants(cfg!(target_arch = "aarch64"))[0];
        let previous = sha256_hex(b"old");
        let candidate = sha256_hex(b"new");
        let mut release = serde_json::json!({"assets":[
            {"name":name,"digest":format!("sha256:{candidate}")},
            {"name":format!("{name}.sha256")},{"name":format!("{name}.sig")}
        ]});
        for tag in [
            "v1.0.45",
            "v1.0.45-ultimate",
            "v1.0.45-patch.1-beta",
            "v1.0.45-custom.4",
        ] {
            release["tag_name"] = tag.into();
            assert!(update_available_for_build(
                &release,
                "1.0.45",
                Some(&previous)
            ));
            assert!(!update_available_for_build(
                &release,
                "1.0.45",
                Some(&candidate)
            ));
            assert!(!update_available_for_build(
                &release,
                "1.0.46",
                Some(&previous)
            ));
        }
        for malformed in ["v1.0.45-", "v1.0.45.1", "v1.0.45-bad/tag", "nightly"] {
            assert_eq!(release_version_tuple(malformed), None);
        }
        release["assets"][0]["digest"] = "sha256:invalid".into();
        assert!(!update_available_for_build(
            &release,
            "1.0.45",
            Some(&previous)
        ));
        release["assets"].as_array_mut().unwrap().pop();
        assert!(!update_available_for_build(
            &release,
            "1.0.44",
            Some(&previous)
        ));
    }

    #[test]
    fn installed_build_labels_follow_the_running_digest() {
        let directory =
            std::env::temp_dir().join(format!("amardns-build-id-{}", unique_stage_suffix()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("builds.json");
        let beta = sha256_hex(b"beta binary");
        let stable = sha256_hex(b"stable binary");

        remember_build(&path, "v1.0.45-beta", &beta).unwrap();
        remember_build(&path, "v1.0.45-custom.4", &stable).unwrap();
        assert_eq!(
            build_tag_for_digest(&path, &beta).as_deref(),
            Some("v1.0.45-beta")
        );
        assert_eq!(
            build_tag_for_digest(&path, &stable).as_deref(),
            Some("v1.0.45-custom.4")
        );
        assert_eq!(build_tag_for_digest(&path, &sha256_hex(b"untracked")), None);

        remember_build(&path, "v1.0.45-ultimate", &stable).unwrap();
        assert_eq!(
            build_tag_for_digest(&path, &stable).as_deref(),
            Some("v1.0.45-ultimate")
        );
        for index in 0..BUILD_HISTORY_LIMIT {
            remember_build(&path, "v1.0.45", &sha256_hex(&index.to_le_bytes())).unwrap();
        }
        assert_eq!(read_build_history(&path).len(), BUILD_HISTORY_LIMIT);
        assert_eq!(build_tag_for_digest(&path, &beta), None);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn test_list_software_binaries_structure() {
        let binaries = list_software_binaries();
        // Should execute cleanly without panicking
        for b in &binaries {
            assert!(!b.name.is_empty());
            assert!(!b.path.is_empty());
            assert!(!b.status.is_empty());
            assert!(!b.version.is_empty());
        }
    }

    #[tokio::test]
    async fn test_remove_software_binary_validation() {
        let err_empty = remove_software_binary("   ").await;
        assert!(err_empty.is_err());
        assert!(err_empty.unwrap_err().contains("Specify binary to remove"));

        // Path traversal protection
        let err_traversal = remove_software_binary("../../../etc/shadow").await;
        assert!(err_traversal.is_err());
        assert!(err_traversal.unwrap_err().contains("path traversal"));

        // Restricted to amardns files only
        let err_non_amardns = remove_software_binary("/etc/passwd").await;
        assert!(err_non_amardns.is_err());
        assert!(
            err_non_amardns
                .unwrap_err()
                .contains("Security restriction")
        );

        let err_not_found = remove_software_binary("amardns-nonexistent-123.bak").await;
        assert!(err_not_found.is_err());
        assert!(err_not_found.unwrap_err().contains("Security restriction"));
    }

    #[tokio::test]
    async fn test_perform_download_tag_sanitization() {
        let err_invalid_chars = perform_download_and_install(Some("v1.0.0;rm -rf /")).await;
        assert!(err_invalid_chars.is_err());
        assert!(
            err_invalid_chars
                .unwrap_err()
                .contains("Security restriction: invalid characters")
        );
    }

    #[test]
    fn test_format_relative_time_str() {
        let age_now = format_relative_time_str(&jiff::Timestamp::now().to_string());
        assert_eq!(age_now, "just now");

        let past = jiff::Timestamp::new(jiff::Timestamp::now().as_second() - 5 * 3600, 0).unwrap();
        let age_hours = format_relative_time_str(&past.to_string());
        assert_eq!(age_hours, "5h ago");

        let past_days =
            jiff::Timestamp::new(jiff::Timestamp::now().as_second() - 3 * 86400, 0).unwrap();
        let age_days = format_relative_time_str(&past_days.to_string());
        assert_eq!(age_days, "3d ago");

        let invalid = format_relative_time_str("not_a_date");
        assert_eq!(invalid, "unknown");
    }

    #[test]
    fn test_safety_watchdog_auto_recovery_candidate_resolution() {
        let temp_dir = std::env::temp_dir().join(format!(
            "amardns_wd_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);

        assert!(recovery_candidates(&temp_dir).is_empty());
        let backup = temp_dir.join("amardns.bak");
        std::fs::write(&backup, b"ordinary unsigned test fixture").unwrap();
        let archive = temp_dir.join("amardns-v1.0.10");
        std::fs::write(&archive, b"unsigned archived fixture").unwrap();
        std::fs::write(temp_dir.join("amardns-builds.json"), b"[]").unwrap();
        assert_eq!(recovery_candidates(&temp_dir), [backup.clone(), archive]);
        assert!(signed_binary(&backup).is_err());
        assert!(software_path("/data/amardns").is_err());
        assert!(software_path("/data/amardns.wal").is_err());
        assert!(software_path("/elsewhere/amardns.bak").is_err());
        // 5. Cleanup
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn release_cdn_is_used_only_when_github_refuses_or_rate_limits() {
        let app = axum::Router::new()
            .route("/ok", axum::routing::get(|| async { "github" }))
            .route(
                "/forbidden",
                axum::routing::get(|| async { StatusCode::FORBIDDEN }),
            )
            .route(
                "/limited",
                axum::routing::get(|| async { StatusCode::TOO_MANY_REQUESTS }),
            )
            .route("/mirror", axum::routing::get(|| async { "mirror" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = |path: &str| reqwest::Url::parse(&format!("{origin}{path}")).unwrap();

        let github = fetch_release_with_fallback(
            &client,
            url("/ok"),
            || panic!("unexpected mirror request"),
            100,
        )
        .await
        .unwrap();
        assert_eq!(github.as_ref(), b"github");
        for path in ["/forbidden", "/limited"] {
            let mirrored =
                fetch_release_with_fallback(&client, url(path), || Ok(url("/mirror")), 100)
                    .await
                    .unwrap();
            assert_eq!(mirrored.as_ref(), b"mirror");
        }
        let missing = fetch_release_with_fallback(
            &client,
            url("/missing"),
            || panic!("unexpected mirror request"),
            100,
        )
        .await
        .unwrap_err();
        assert!(missing.contains("404"));
        let too_large =
            fetch_release_with_fallback(&client, url("/forbidden"), || Ok(url("/mirror")), 2)
                .await
                .unwrap_err();
        assert!(too_large.contains("download size limit"));
        server.abort();
    }

    #[test]
    fn test_release_cdn_keeps_base_path_and_requires_https() {
        let base = "https://cdn.example.com/amardns/";
        let metadata = release_cdn_url(base, "/releases?per_page=100").unwrap();
        assert_eq!(
            metadata.as_str(),
            "https://cdn.example.com/amardns/releases?per_page=100"
        );
        let binary = release_cdn_url(base, "/download/v1.0.42/amardns").unwrap();
        assert_eq!(binary.path(), "/amardns/download/v1.0.42/amardns");
        assert!(release_cdn_url("http://cdn.example.com", "/releases/latest").is_err());
        assert!(release_cdn_url("https://secret@cdn.example.com", "/releases/latest").is_err());
    }

    #[test]
    fn arm64_selects_its_own_binary_and_checksum() {
        let assets = serde_json::json!([
            {"name": "amardns"},
            {"name": "amardns-arm64"},
            {"name": "amardns.sha256"},
            {"name": "amardns-arm64.sha256"}
        ]);
        let assets = assets.as_array().unwrap();
        assert_eq!(release_binary_name(assets, true), Some("amardns-arm64"));
        assert_eq!(release_binary_name(assets, false), Some("amardns"));
        assert_eq!(release_binary_name(&assets[..3], true), None);
    }

    #[test]
    fn preflight_preserves_persistent_policy_compatibility() {
        let new = "AMARDNS_OK: binary self-test passed wal=2 (v1.0.45)";
        let old = "AMARDNS_OK: binary preflight passed (v1.0.45)";
        assert_eq!(
            parse_binary_preflight(new, "/data/policy").unwrap(),
            "1.0.45"
        );
        assert!(
            parse_binary_preflight(old, "/data/policy")
                .unwrap_err()
                .contains("policy WAL")
        );
        assert_eq!(parse_binary_preflight(old, ":memory:").unwrap(), "1.0.45");
        assert!(parse_binary_preflight("unexpected", ":memory:").is_err());
    }

    #[test]
    fn signed_install_recovers_each_receipt_boundary() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let secret = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(secret.as_ref()).unwrap();
        let key = Some(pair.public_key().as_ref());
        let dir = std::env::temp_dir().join(format!("amardns-install-{}", unique_stage_suffix()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("amardns");
        let a = b"first test artifact";
        let b = b"second test artifact";
        let old = pair.sign(a);
        let new = pair.sign(b);
        install_signed_pair_with_key(&path, a, old.as_ref(), key).unwrap();
        assert!(install_signed_pair_with_key(&path, b, old.as_ref(), key).is_err());
        std::fs::write(signature_path(&path, true), new.as_ref()).unwrap();
        assert_eq!(signed_binary_with_key(&path, key).unwrap().0, a);
        std::fs::write(&path, b).unwrap();
        assert_eq!(signed_binary_with_key(&path, key).unwrap().0, b);
        install_signed_pair_with_key(&path, a, old.as_ref(), key).unwrap();
        assert_eq!(signed_binary_with_key(&path, key).unwrap().0, a);
        assert!(!signature_path(&path, true).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_verify_release_signature() {
        // RFC 8032 Test Vector 1 for Ed25519
        let pubkey_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let pubkey_bytes = crate::dns::dnssec::hex_decode(pubkey_hex).unwrap();
        let msg = b"";
        let sig_hex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        let sig_bytes = crate::dns::dnssec::hex_decode(sig_hex).unwrap();

        // Valid signature over binary content
        assert!(
            verify_release_signature(
                msg,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                &sig_bytes,
                Some(&pubkey_bytes)
            )
            .is_ok()
        );

        // Tampered signature should fail
        let mut bad_sig = sig_bytes.clone();
        bad_sig[0] ^= 0xFF;
        assert!(
            verify_release_signature(
                msg,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                &bad_sig,
                Some(&pubkey_bytes)
            )
            .is_err()
        );
    }
}
