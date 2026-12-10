use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::security::auth::check_auth;
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // AI export / import / prune
        .route("/api/ai/export", get(ai_export))
        .route("/api/ai/export/", get(ai_export))
        .route("/api/ai/export/{key}", get(ai_export_key))
        .route("/api/ai/import", post(ai_import))
        .route("/api/ai/import/", post(ai_import))
        .route("/api/ai/import/{key}", post(ai_import_key))
        .route("/api/ai/prune", post(ai_prune))
        .route("/api/ai/prune/", post(ai_prune))
        .route("/api/ai/prune/{key}", post(ai_prune_key))
        // AI Brain Telemetry & Learning Curve
        .route("/api/ai/brain", get(get_ai_brain))
        .route("/api/ai/brain/", get(get_ai_brain))
        .route("/api/ai/brain/{key}", get(get_ai_brain_key))
}

pub async fn get_ai_brain(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    handle_get_ai_brain(&state, None, &headers).await
}

pub async fn get_ai_brain_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    handle_get_ai_brain(&state, Some(&key), &headers).await
}

pub async fn handle_get_ai_brain(
    state: &AppState,
    key: Option<&str>,
    headers: &HeaderMap,
) -> Response {
    let auth = check_auth(state, key, headers, "/api/ai/brain");
    if !auth.is_view_or_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Unauthorized" })),
        )
            .into_response();
    }

    let brain_cycles = state.brain.training_cycles.load(Ordering::Relaxed);
    let domain_iq_size = state.brain.domain_iq.read().len();
    let markov_size = state.brain.markov_model.read().len();
    let zero_day_blocks = state.brain.zero_day_blocks.load(Ordering::Relaxed);
    let typo_blocks = state.brain.typo_blocks.load(Ordering::Relaxed);
    let fp_suppressions = state.brain.fp_suppressions.load(Ordering::Relaxed);
    let (neg_cache_size, neg_cache_hits) = state.cache.get_neg_stats();
    let total_evaluations = state.brain.decisions_made.load(Ordering::Relaxed);
    let neural_weights = *state.brain.neural_weights.read();
    let recent_decisions = state.brain.get_recent_decisions(100);
    let memory_bytes = state.brain.memory_bytes();

    // Measure live inference speed on this server
    let t0 = std::time::Instant::now();
    state.brain.evaluate_internal("telemetry.probe.internal");
    let actual_inference_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let percent = |queries: u64, blocked: u64| {
        (queries > 0).then(|| {
            (1000.0 * queries.saturating_sub(blocked) as f64 / queries as f64).round() / 10.0
        })
    };
    let current_hour = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600;
    let mut hourly_totals = [0u64; 24];
    let mut chart_points = Vec::with_capacity(8);
    let unblocked_percent;
    {
        let logs = state.recent_queries.read();
        unblocked_percent = percent(
            logs.len() as u64,
            logs.iter().filter(|log| log.status == "BLOCKED").count() as u64,
        );
        for offset in (0..8).rev() {
            let hour = current_hour.saturating_sub(offset);
            let mut domains = std::collections::HashSet::new();
            let mut queries = 0;
            let mut blocked = 0;
            for log in logs.iter().filter(|log| log.t / 3_600_000 == hour) {
                queries += 1;
                blocked += u64::from(log.status == "BLOCKED");
                domains.insert(&log.domain);
            }
            hourly_totals[(hour % 24) as usize] = queries;
            chart_points.push(serde_json::json!({"label": format!("{:02}:00", hour % 24), "queries": queries,
                "unblockedPercent": percent(queries, blocked), "domains": domains.len(), "threats": blocked, "hour": hour % 24}));
        }
    }
    let avg_upstream_lat: u32 = {
        let snaps = state.upstreams.snapshot();
        let lats: Vec<u32> = snaps
            .iter()
            .filter_map(|u| {
                u.get("latencyMs")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32)
            })
            .filter(|&l| l > 0 && l < 5000)
            .collect();
        if !lats.is_empty() {
            (lats.iter().sum::<u32>() / lats.len() as u32).max(1)
        } else {
            0
        }
    };

    Json(serde_json::json!({
        "ok": true,
        "engine": "AmarDNS Perpetual AI Brain",
        "version": format!("{}.{:02}.{:02}", 1 + (brain_cycles / 10000), (brain_cycles / 100) % 100, brain_cycles % 100),
        "status": "active_learning",
        "stats": {
            "totalEvaluations": total_evaluations,
            "trainingCycles": brain_cycles,
            "domainIQCount": domain_iq_size,
            "markovBigrams": markov_size,
            "zeroDayBlocks": zero_day_blocks,
            "typoBlocks": typo_blocks,
            "fpSuppressions": fp_suppressions,
            "negCacheHits": neg_cache_hits,
            "negCacheSize": neg_cache_size,
            "inferenceSpeedMs": (actual_inference_ms * 1000.0).round() / 1000.0,
            "unblockedQueryPercent": unblocked_percent,
            "averageUpstreamLatencyMs": avg_upstream_lat,
            "memoryBytes": memory_bytes,
            "memoryKB": (memory_bytes as f64 / 1024.0).round(),
            "neuralWeights": neural_weights,
            "featureLabels": [
                "Domain Length Ratio",
                "Shannon Entropy",
                "Vowel Ratio",
                "Digit Ratio",
                "Consonant Clusters",
                "Markov Anomaly",
                "Brand Proximity",
                "Domain IQ History"
            ]
        },
        "chart": {
            "points": chart_points,
            "hourlyTraffic": hourly_totals
        },
        "recentDecisions": recent_decisions
    })).into_response()
}

pub async fn ai_export(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/ai/export");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin authorization required" })),
        )
            .into_response();
    }
    let export_val = state.brain.export_json();
    let data = serde_json::to_string(&export_val).unwrap_or_else(|_| "{}".to_string());
    Json(serde_json::json!({
        "ok": true,
        "chunked": false,
        "data": data
    }))
    .into_response()
}

pub async fn ai_export_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/ai/export");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin authorization required" })),
        )
            .into_response();
    }
    let export_val = state.brain.export_json();
    let data = serde_json::to_string(&export_val).unwrap_or_else(|_| "{}".to_string());
    Json(serde_json::json!({
        "ok": true,
        "chunked": false,
        "data": data
    }))
    .into_response()
}

pub async fn ai_import(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> Response {
    handle_ai_import(state, None, req).await
}

pub async fn ai_import_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    req: axum::extract::Request,
) -> Response {
    handle_ai_import(state, Some(&key), req).await
}

async fn handle_ai_import(
    state: Arc<AppState>,
    key: Option<&str>,
    req: axum::extract::Request,
) -> Response {
    if !check_auth(&state, key, req.headers(), "/api/ai/import").is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"ok": false, "error":"Admin authorization required"})),
        )
            .into_response();
    }
    let json = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            let media = media.trim().to_ascii_lowercase();
            media == "application/json"
                || (media.starts_with("application/") && media.ends_with("+json"))
        });
    if !json {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    static IMPORT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let Ok(permit) = IMPORT.try_acquire() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"ok":false,"error":"An import is in progress"})),
        )
            .into_response();
    };
    const IMPORT_LIMIT: usize = 16 * 1024 * 1024;
    let body = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        axum::body::to_bytes(req.into_body(), IMPORT_LIMIT),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(
                serde_json::json!({"ok": false, "error":"Cannot read backup within 16 MiB limit"}),
            ),
        )
            .into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    let worker = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        worker.brain.import_bytes(&body)
    })
    .await;
    match result {
        Ok(Ok(count)) => {
            state.log_action(
                "ai_brain_imported",
                &format!("Restored {count} domains into AI brain"),
            );
            Json(serde_json::json!({"ok": true, "restored": count})).into_response()
        }
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok":false,"error":error})),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn ai_prune(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let auth = check_auth(&state, None, &headers, "/api/ai/prune");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin authorization required" })),
        )
            .into_response();
    }
    let pruned = state.brain.prune_noise();
    state.log_action(
        "ai_brain_pruned",
        &format!("Pruned {} noise domains from brain", pruned),
    );
    Json(serde_json::json!({ "ok": true, "pruned": pruned })).into_response()
}

pub async fn ai_prune_key(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = check_auth(&state, Some(&key), &headers, "/api/ai/prune");
    if !auth.is_admin() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "ok": false, "error": "Admin authorization required" })),
        )
            .into_response();
    }
    let pruned = state.brain.prune_noise();
    state.log_action(
        "ai_brain_pruned",
        &format!("Pruned {} noise domains from brain", pruned),
    );
    Json(serde_json::json!({ "ok": true, "pruned": pruned })).into_response()
}
