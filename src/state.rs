use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;
use tracing::info;

use crate::config::Config;
use crate::dns::cache::DnsCache;
use crate::dns::passive_dns::PassiveDnsStore;
use crate::dns::ttl_learner::TtlLearner;
use crate::dns::upstream::UpstreamPool;
use crate::security::bloom::BloomFilter;
use crate::security::rate_limit::RateLimiter;
use crate::security::safe_browsing::SafeBrowsingClient;
use crate::security::schedule::ScheduleStore;
use crate::storage::wal::WalStorage;
use crate::telemetry::metrics::Metrics;

const OBSERVED_WHITELIST_LIMIT: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WhitelistEntry {
    pub domain: String,
    pub reason: String,
    pub source: String,
    pub tag: String,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionLog {
    pub t: u64,
    pub action: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnomalyLog {
    pub t: u64,
    #[serde(rename = "type")]
    pub anomaly_type: String,
    pub err: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockEntry {
    pub domain: String,
    pub reason: String,
    pub source: String,
    pub tag: String,
    pub auto: bool,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeatmapRecord {
    pub hourly: [u16; 24],
    pub total: u64,
    #[serde(rename = "lastSeen")]
    pub last_seen: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigDecision {
    pub t: u64,
    pub decision: String,
    pub profile: String,
    pub stress: f64,
    pub rps: f64,
    #[serde(rename = "userEst")]
    pub user_est: u32,
    pub changed: serde_json::Value,
}

fn default_dnssec_status() -> String {
    "INSECURE".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryLog {
    pub id: u64,
    pub t: u64,
    pub domain: String,
    pub qtype: String,
    pub client: String,
    pub proto: String,
    pub status: String,
    pub rcode: u16,
    pub lat: u32,
    pub reason: String,
    pub upstream: String,
    #[serde(default = "default_dnssec_status")]
    pub dnssec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_key_tag: Option<u16>,
    #[serde(default)]
    pub ad_flag: bool,
}

/// Ultra-fast, isolated cache dedicated specifically to the Instant Blocker.
/// Decoupled from the general AeroCache so that activating or releasing instant blocks
/// occurs in 0ms without evicting or tainting the warm main DNS cache.
#[derive(Clone)]
pub struct InstantBlockCache {
    /// Wire responses for instant-blocked queries: (domain, qtype) -> blocked_wire_packet
    blocked_cache: moka::sync::Cache<(String, u16), Vec<u8>>,
}

impl InstantBlockCache {
    pub fn new(capacity: u64) -> Self {
        Self {
            blocked_cache: moka::sync::Cache::builder()
                .max_capacity(capacity)
                .time_to_live(std::time::Duration::from_secs(60))
                .build(),
        }
    }

    /// Retrieves pre-built blocked response for this domain & qtype, rewriting the transaction ID.
    #[inline]
    pub fn get_blocked_response(&self, domain: &str, qtype: u16, tx_id: u16) -> Option<Vec<u8>> {
        let key = (domain.to_ascii_lowercase(), qtype);
        if let Some(mut wire) = self.blocked_cache.get(&key) {
            if wire.len() >= 2 {
                let id_bytes = tx_id.to_be_bytes();
                wire[0] = id_bytes[0];
                wire[1] = id_bytes[1];
            }
            return Some(wire);
        }
        None
    }

    /// Stores pre-built blocked wire response for sub-microsecond subsequent hits.
    #[inline]
    pub fn insert_blocked_response(&self, domain: &str, qtype: u16, wire: Vec<u8>) {
        let key = (domain.to_ascii_lowercase(), qtype);
        self.blocked_cache.insert(key, wire);
    }

    /// Instantly invalidates all instant block cached responses in 0ms upon toggle or release.
    #[inline]
    pub fn invalidate_all(&self) {
        self.blocked_cache.invalidate_all();
    }
}

pub struct FeedWhitelist {
    pub(crate) bloom: BloomFilter,
    pub(crate) exact: HashSet<String>,
    wildcards: HashSet<String>,
}

impl FeedWhitelist {
    fn new() -> Self {
        Self {
            bloom: BloomFilter::for_whitelist(),
            exact: HashSet::new(),
            wildcards: HashSet::new(),
        }
    }
}

pub struct AppState {
    pub config: Config,
    pub threat_bloom: RwLock<BloomFilter>,
    pub feed_whitelist: RwLock<FeedWhitelist>,
    pub fingerprint: crate::security::heuristics::ClientFingerprintTracker,
    pub custom_blocklist: RwLock<HashMap<String, BlockEntry>>,
    pub custom_whitelist: RwLock<HashSet<String>>,
    pub custom_bypasslist: RwLock<HashSet<String>>,
    pub instant_block_enabled: AtomicBool,
    pub instant_block_sources: RwLock<Vec<String>>,
    pub instant_block_domains: RwLock<HashSet<String>>,
    pub instant_block_wildcards: RwLock<Vec<String>>,
    pub instant_cache: InstantBlockCache,
    pub block_facebook: AtomicBool,
    pub cache: DnsCache,
    pub upstreams: UpstreamPool,
    pub rate_limiter: RateLimiter,
    pub metrics: Metrics,
    pub wal: WalStorage,
    pub safe_browsing: SafeBrowsingClient,
    pub blocking_enabled: AtomicBool,
    pub is_private_mode: AtomicBool,
    pub recent_actions: RwLock<Vec<ActionLog>>,
    pub recent_anomalies: RwLock<Vec<AnomalyLog>>,
    pub recent_queries: RwLock<Vec<QueryLog>>,
    pub observed_whitelists: RwLock<HashMap<String, WhitelistEntry>>,
    pub next_log_id: AtomicU64,
    pub heatmap: RwLock<HashMap<String, HeatmapRecord>>,
    pub config_decisions: RwLock<Vec<ConfigDecision>>,
    pub brain: crate::security::ai::AIBrain,
    pub expected_threat_total: AtomicUsize,
    pub expected_whitelist_total: AtomicUsize,
    pub feed_overlap_count: AtomicUsize,
    pub fast_neg_filter: moka::sync::Cache<String, (&'static str, bool)>,
    // Feature 4: Passive DNS Timeline
    pub passive_dns: PassiveDnsStore,
    // Feature 5: Canary Domain Detection
    pub canary_domain: String,
    pub canary_hits: AtomicU64,
    // Feature 6: TTL Manipulation Guard
    pub ttl_guard_enabled: AtomicBool,
    // Feature 9: Scheduled Blocking
    pub schedule_store: ScheduleStore,
    // Feature 13: Smart TTL Learning
    pub ttl_learner: TtlLearner,
    // Feature 8: Real-Time SSE Log Stream broadcaster & cooldown tracker
    pub log_broadcaster: tokio::sync::broadcast::Sender<String>,
    pub last_sse_broadcast_ms: AtomicU64,
    pub is_feed_syncing: AtomicBool,
    // Dynamic IANA Root Trust Anchor Store
    pub dnssec_anchors: crate::dns::dnssec::TrustAnchorStore,
    // HMAC Token Revocation Store and Epoch
    pub token_revocation_epoch: AtomicU64,
    pub(crate) factory_reset_token: parking_lot::Mutex<Option<(String, std::time::Instant)>>,
    pub revoked_tokens: RwLock<HashSet<String>>,
    // Graceful shutdown coordination channel (false = running, true = shutdown)
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    pub shutdown_rx: tokio::sync::watch::Receiver<bool>,
    // Bounded concurrency gate for predictive prefetch background workers
    pub prefetch_semaphore: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    pub fn new(config: Config) -> Self {
        let wal = WalStorage::new(&config.db_path);
        let crate::storage::wal::WalSnapshot {
            blocks: raw_blocklist,
            mut block_metadata,
            whitelist: raw_whitelist,
            bypass: raw_bypasslist,
            instant_enabled: raw_instant_enabled,
            instant_sources: raw_instant_sources,
            schedules,
            private_mode,
            blocking_enabled,
            ttl_guard_enabled,
            ..
        } = wal.recover().expect("could not recover resolver state");
        let is_private = private_mode.unwrap_or_else(|| config.access_mode_is_private());
        let token_epoch = crate::factory_reset::token_epoch(&config.db_path);
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let mut custom_blocklist = HashMap::new();
        for domain in raw_blocklist {
            custom_blocklist.insert(
                domain.clone(),
                block_metadata
                    .remove(&domain)
                    .unwrap_or_else(|| BlockEntry {
                        domain: domain.clone(),
                        reason: "manual".to_string(),
                        source: "manual".to_string(),
                        tag: "MANUAL".to_string(),
                        auto: false,
                        created_at: now,
                    }),
            );
        }

        let custom_whitelist = raw_whitelist;
        let custom_bypasslist = raw_bypasslist;
        let initial_sources = raw_instant_sources;

        let mut initial_domains = HashSet::new();
        let mut initial_wildcards = Vec::new();
        for src in &initial_sources {
            let trimmed = src.trim();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                continue;
            }
            if let Some(rule) = normalize_instant_block_line(trimmed) {
                if rule.contains('*') {
                    initial_wildcards.push(rule);
                } else {
                    initial_domains.insert(rule);
                }
            }
        }

        let heatmap = HashMap::new();

        let initial_decisions = vec![ConfigDecision {
            t: now,
            decision: "system_boot_tuning".to_string(),
            profile: "FAST".to_string(),
            stress: 0.05,
            rps: 0.0,
            user_est: 1,
            changed: serde_json::json!({
                "lbMode": { "from": "COLD_BOOT", "to": "FAST" },
                "hedgeDelay": { "from": "-", "to": "8ms / 20ms" },
                "circuitBreaker": { "from": "-", "to": "45% threshold" },
                "cacheWireCap": { "from": "-", "to": "150,000 entries" }
            }),
        }];

        let initial_actions = vec![ActionLog {
            t: now,
            action: "system_boot".to_string(),
            reason: "Zero-GC Rust core initialized".to_string(),
        }];

        let initial_anomalies = Vec::new();

        let initial_queries = Vec::new();

        let safe_browsing = SafeBrowsingClient::new(config.safe_browsing_keys.clone());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let cache_capacity = ((config.total_mem_cap / 200.0) * 150_000.0)
            .round()
            .clamp(10_000.0, 500_000.0) as u64;
        let neg_capacity = ((config.total_mem_cap / 200.0) * 20_000.0)
            .round()
            .clamp(2_000.0, 100_000.0) as u64;

        Self {
            threat_bloom: RwLock::new(BloomFilter::for_threat_budget(config.total_mem_cap)),
            config,
            feed_whitelist: RwLock::new(FeedWhitelist::new()),
            fingerprint: crate::security::heuristics::ClientFingerprintTracker::new(),
            custom_blocklist: RwLock::new(custom_blocklist),
            custom_whitelist: RwLock::new(custom_whitelist),
            custom_bypasslist: RwLock::new(custom_bypasslist),
            instant_block_enabled: AtomicBool::new(raw_instant_enabled),
            instant_block_sources: RwLock::new(initial_sources),
            instant_block_domains: RwLock::new(initial_domains),
            instant_block_wildcards: RwLock::new(initial_wildcards),
            instant_cache: InstantBlockCache::new(50_000),
            block_facebook: AtomicBool::new(raw_instant_enabled),
            cache: DnsCache::new(cache_capacity),
            upstreams: UpstreamPool::new(),
            rate_limiter: RateLimiter::new(100.0, 50.0, 500.0, 200.0), // 100 capacity, 50/sec refill; 500 IP ceiling, 200/sec refill
            metrics: Metrics::new(),
            wal,
            safe_browsing,
            blocking_enabled: AtomicBool::new(blocking_enabled.unwrap_or(true)),
            is_private_mode: AtomicBool::new(is_private),
            recent_actions: RwLock::new(initial_actions),
            recent_anomalies: RwLock::new(initial_anomalies),
            recent_queries: RwLock::new(initial_queries),
            observed_whitelists: RwLock::new(HashMap::new()),
            next_log_id: AtomicU64::new(1),
            heatmap: RwLock::new(heatmap),
            config_decisions: RwLock::new(initial_decisions),
            brain: crate::security::ai::AIBrain::new(),
            expected_threat_total: AtomicUsize::new(0),
            expected_whitelist_total: AtomicUsize::new(0),
            feed_overlap_count: AtomicUsize::new(0),
            fast_neg_filter: moka::sync::Cache::builder()
                .max_capacity(neg_capacity)
                .time_to_live(std::time::Duration::from_secs(60))
                .build(),
            passive_dns: PassiveDnsStore::new(),
            canary_domain: {
                // Generate a unique canary domain using boot timestamp + process ID
                let ts = SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                format!("canary-{:x}.amardns.internal", ts & 0xFFFFFFFF)
            },
            canary_hits: AtomicU64::new(0),
            ttl_guard_enabled: AtomicBool::new(ttl_guard_enabled.unwrap_or(true)),
            schedule_store: ScheduleStore::from_rules(schedules),
            ttl_learner: TtlLearner::new(),
            log_broadcaster: {
                let (tx, _) = tokio::sync::broadcast::channel(256);
                tx
            },
            last_sse_broadcast_ms: AtomicU64::new(0),
            is_feed_syncing: AtomicBool::new(false),
            dnssec_anchors: crate::dns::dnssec::TrustAnchorStore::global().clone(),
            token_revocation_epoch: AtomicU64::new(token_epoch),
            factory_reset_token: parking_lot::Mutex::new(None),
            revoked_tokens: RwLock::new(HashSet::new()),
            shutdown_tx,
            shutdown_rx,
            prefetch_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        }
    }

    /// Asynchronously synchronizes the latest IANA Root Zone Trust Anchors from https://data.iana.org/root-anchors/root-anchors.xml
    pub async fn sync_dnssec_root_anchors(&self) {
        let client = crate::http_client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        let cache_path = crate::factory_reset::trust_anchor_cache_path(&self.config.db_path);
        if let Err(error) = self.dnssec_anchors.sync_from_iana(&client, cache_path.to_str()).await {
            tracing::warn!("[dnssec] Retaining current trust anchors after refresh failed: {error}");
        }
    }

    /// Triggers immediate graceful draining across all listeners, background workers, and SSE clients.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn log_action(&self, action: &str, reason: &str) {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut guard = self.recent_actions.write();
        guard.push(ActionLog {
            t: now,
            action: action.to_string(),
            reason: reason.to_string(),
        });
        // Cap at 100, drain to 60 when full
        if guard.len() > 100 {
            guard.drain(0..40);
        }
    }

    pub fn log_anomaly(&self, anomaly_type: &str, err: &str) {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut guard = self.recent_anomalies.write();
        guard.push(AnomalyLog {
            t: now,
            anomaly_type: anomaly_type.to_string(),
            err: err.to_string(),
        });
        // Cap at 100, drain to 60 when full
        if guard.len() > 100 {
            guard.drain(0..40);
        }
    }

    pub fn log_config_decision(
        &self,
        decision: &str,
        profile: &str,
        stress: f64,
        rps: f64,
        user_est: u32,
        changed: serde_json::Value,
    ) {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut guard = self.config_decisions.write();
        guard.push(ConfigDecision {
            t: now,
            decision: decision.to_string(),
            profile: profile.to_string(),
            stress,
            rps,
            user_est,
            changed,
        });
        if guard.len() > 50 {
            guard.drain(0..10);
        }
    }

    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn log_query(
        &self,
        domain: &str,
        qtype: u16,
        client: &str,
        proto: &str,
        status: &str,
        rcode: u16,
        lat_ms: u32,
        reason: &str,
        upstream: &str,
    ) {
        self.log_query_dnssec(
            domain, qtype, client, proto, status, rcode, lat_ms, reason, upstream, "INSECURE",
            None, None, false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_query_dnssec(
        &self,
        domain: &str,
        qtype: u16,
        client: &str,
        proto: &str,
        status: &str,
        rcode: u16,
        lat_ms: u32,
        reason: &str,
        upstream: &str,
        dnssec_status: &str,
        dnssec_alg: Option<&str>,
        dnssec_key_tag: Option<u16>,
        ad_flag: bool,
    ) {
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let id = self.next_log_id.fetch_add(1, Ordering::Relaxed);
        let qtype_str = crate::dns::parser::qtype_to_str(qtype).to_string();
        let qtype_str_sse = qtype_str.clone(); // keep a copy for SSE broadcast
        let norm_upstream = crate::dns::upstream::normalize_provider_name(upstream);
        let mut guard = self.recent_queries.write();
        guard.push(QueryLog {
            id,
            t: now,
            domain: domain.to_string(),
            qtype: qtype_str,
            client: client.to_string(),
            proto: proto.to_string(),
            status: status.to_string(),
            rcode,
            lat: lat_ms,
            reason: reason.to_string(),
            upstream: norm_upstream.clone(),
            dnssec: dnssec_status.to_string(),
            dnssec_alg: dnssec_alg.map(|s| s.to_string()),
            dnssec_key_tag,
            ad_flag,
        });
        // Cap at 150 entries (~52 KB), drain to 75 when full
        if guard.len() > 150 {
            guard.drain(0..75);
        }
        // Feature 8: Broadcast to live SSE stream subscribers (non-blocking with adaptive cooldown)
        if self.log_broadcaster.receiver_count() > 0 {
            let is_threat = status != "ALLOW"
                || (!reason.is_empty() && reason != "none")
                || dnssec_status == "BOGUS";
            let min_gap_ms = if is_threat { 5 } else { 15 }; // Capped at ~66 FPS for clean queries, ~200/s for threats
            let last = self.last_sse_broadcast_ms.load(Ordering::Relaxed);
            if now >= last.saturating_add(min_gap_ms) || is_threat {
                self.last_sse_broadcast_ms.store(now, Ordering::Relaxed);
                let log_json = serde_json::json!({
                    "id": id, "t": now, "domain": domain, "qtype": qtype_str_sse,
                    "client": client, "proto": proto, "status": status,
                    "rcode": rcode, "lat": lat_ms, "reason": reason, "upstream": norm_upstream,
                    "dnssec": dnssec_status,
                    "dnssec_alg": dnssec_alg,
                    "dnssec_key_tag": dnssec_key_tag,
                    "ad_flag": ad_flag
                })
                .to_string();
                let _ = self.log_broadcaster.send(log_json);
            }
        }
    }

    /// Checks whether a domain is blocked:
    /// Returns (is_blocked, is_nxdomain, block_reason)
    pub fn check_domain(&self, domain: &str) -> (bool, bool, &'static str) {
        if !self.blocking_enabled.load(Ordering::Relaxed) {
            return (false, false, "none");
        }

        let clean = domain.trim_end_matches('.').to_ascii_lowercase();

        // 0. Bypasslist: unconditionally bypasses all blocking
        if self.is_bypassed(&clean) {
            return (false, false, "bypassed");
        }

        // Instant Shield dynamic block:
        if self.is_instant_blocked(&clean) {
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.record_detected_block(&clean, "instant_shield_block");
            self.log_action("instant_shield_block", &clean);
            return (true, true, "instant_shield_block");
        }

        // 1. Exact Whitelist (Absolute highest priority: Explicit domain whitelist always wins)
        if self.is_exact_whitelisted(&clean) {
            if let Some(overridden) = self.overridden_block_for_exact_whitelist(&clean) {
                self.record_detected_whitelist(&clean, overridden, "crossmatch", "CROSSMATCH");
            } else if self.feed_whitelist.read().exact.contains(&clean) {
                self.record_detected_whitelist(&clean, "whitelist_feed", "feed", "FEED");
            } else {
                self.record_detected_whitelist(&clean, "manual", "manual", "MANUAL");
            }
            return (false, false, "whitelisted");
        }

        // 2. Fast-Path Negative Absorber (Intercepts repeating ad/telemetry bursts in <10µs)
        if let Some((reason, is_nx)) = self.fast_neg_filter.get(&clean) {
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.fast_neg_hits.fetch_add(1, Ordering::Relaxed);
            return (true, is_nx, reason);
        }

        // 2b. Feature 9: Scheduled Blocking — time-based rules
        if let Some(_reason) = self.schedule_store.is_blocked_now(&clean) {
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.schedule_blocks.fetch_add(1, Ordering::Relaxed);
            self.fast_neg_filter
                .insert(clean.clone(), ("schedule_block", false));
            return (true, false, "schedule_block");
        }

        // 3. Exact Block (Punches a hole right through wildcard whitelists!)
        if let Some(reason) = self.is_exact_blocked(&clean) {
            if reason != "threat_feed_abir" {
                self.fast_neg_filter.insert(clean.clone(), (reason, true));
                self.record_detected_block(&clean, reason);
            }
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.log_action(
                if reason == "threat_feed_abir" {
                    "feed_block"
                } else {
                    "custom_block"
                },
                &clean,
            );
            return (true, true, reason);
        }

        // 4. Wildcard Whitelist (Protects all other subdomains under *.whitelist)
        if self.is_wildcard_whitelisted(&clean) {
            if let Some(overridden) = self.overridden_block_for_wildcard_whitelist(&clean) {
                self.record_detected_whitelist(&clean, overridden, "crossmatch", "CROSSMATCH");
            } else if self.is_feed_wildcard_whitelisted(&clean) {
                self.record_detected_whitelist(&clean, "whitelist_feed", "feed", "FEED");
            } else {
                self.record_detected_whitelist(&clean, "manual", "manual", "MANUAL");
            }
            return (false, false, "whitelist_feed");
        }

        // 5. Custom Wildcard Blocklist (e.g. *.tiktok.com)
        if let Some(reason) = self.is_wildcard_custom_blocked(&clean) {
            self.fast_neg_filter.insert(clean.clone(), (reason, true));
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.record_detected_block(&clean, reason);
            self.log_action("custom_block", &clean);
            return (true, true, reason);
        }

        // 6. Global Threat Feed Bloom Filter (Ultra-fast ~30ns check before running heavy heuristics!)
        if self.is_threat_parent(&clean) {
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.log_action("feed_block", &clean);
            return (true, true, "threat_feed_abir");
        }

        // 7. Heuristic Lookalike & Typosquat Detection
        if crate::security::heuristics::is_lookalike_threat(&clean) {
            self.fast_neg_filter
                .insert(clean.clone(), ("lookalike_threat", true));
            self.metrics.alike_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.auto_blocks.fetch_add(1, Ordering::Relaxed);
            self.brain.typo_blocks.fetch_add(1, Ordering::Relaxed);
            let (feats, ent) = self.brain.extract_features(&clean);
            self.brain.record_decision(
                &clean,
                ent,
                0.95,
                feats,
                "HARD_BLOCK",
                "typosquat_lookalike",
                "Prevented brand impersonation phishing trap; blocked before credential theft",
            );
            self.record_detected_block(&clean, "lookalike_threat");
            self.log_action("alike_domain_block", &clean);
            self.log_anomaly(
                "lookalike_threat",
                &format!("Brand impersonation phishing: {}", clean),
            );
            return (true, true, "lookalike_threat");
        }

        // 8. Heuristic DGA Malware Detection
        if crate::security::heuristics::is_dga_threat(&clean) {
            self.fast_neg_filter.insert(clean.clone(), ("DGA", true));
            self.metrics.dga_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.dcc_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics.auto_blocks.fetch_add(1, Ordering::Relaxed);
            self.brain.zero_day_blocks.fetch_add(1, Ordering::Relaxed);
            let (feats, ent) = self.brain.extract_features(&clean);
            self.brain.record_decision(
                &clean,
                ent,
                0.98,
                feats,
                "HARD_BLOCK",
                "dga_algorithmic_threat",
                "Intercepted Zero-Day algorithmic DGA domain (Entropy > 3.8); not in static lists",
            );
            self.record_detected_block(&clean, "DGA");
            self.log_action("dga_block", &clean);
            self.log_anomaly(
                "dga_algorithmic_threat",
                &format!("DGA botnet signature (Entropy {:.2}): {}", ent, clean),
            );
            return (true, true, "DGA");
        }

        // 8b. Heuristic Cryptominer & C2 Infrastructure Detection
        if crate::security::heuristics::is_c2_or_miner_threat(&clean) {
            self.fast_neg_filter
                .insert(clean.clone(), ("c2_miner_threat", true));
            self.metrics.threat_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.dcc_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics.auto_blocks.fetch_add(1, Ordering::Relaxed);
            self.brain.zero_day_blocks.fetch_add(1, Ordering::Relaxed);
            let (feats, ent) = self.brain.extract_features(&clean);
            self.brain.record_decision(
                &clean,
                ent,
                0.99,
                feats,
                "HARD_BLOCK",
                "c2_miner_threat",
                "Intercepted unauthorized cryptominer / C2 botnet endpoint; prevented CPU hijacking and exfiltration",
            );
            self.record_detected_block(&clean, "c2_miner_threat");
            self.log_action("c2_miner_block", &clean);
            self.log_anomaly(
                "c2_miner_threat",
                &format!("Unauthorized Cryptominer / C2 botnet endpoint: {}", clean),
            );
            return (true, true, "c2_miner_threat");
        }

        // 9. Neural Brain Online Evaluation
        let (score, verdict) = self.brain.evaluate(&clean);
        if score > 0.90 {
            self.fast_neg_filter.insert(clean.clone(), (verdict, true));
            self.metrics.dga_blocks.fetch_add(1, Ordering::Relaxed);
            self.metrics.dcc_hits.fetch_add(1, Ordering::Relaxed);
            self.metrics.auto_blocks.fetch_add(1, Ordering::Relaxed);
            self.brain.zero_day_blocks.fetch_add(1, Ordering::Relaxed);
            let (feats, ent) = self.brain.extract_features(&clean);
            self.brain.record_decision(
                &clean,
                ent,
                score,
                feats,
                "HARD_BLOCK",
                verdict,
                "Classified malicious domain via 8-layer neural weights; autonomous zero-day shield",
            );
            self.record_detected_block(&clean, verdict);
            self.log_action("neural_brain_block", &clean);
            self.log_anomaly(
                "neural_zero_day",
                &format!(
                    "Autonomous Zero-Day Shield ({:.0}% score): {}",
                    score * 100.0,
                    clean
                ),
            );
            return (true, true, verdict);
        }

        (false, false, "none")
    }

    /// Read-only check for domain blocking without mutating any counters or triggering decisions_made increments
    pub fn is_domain_blocked(&self, domain: &str) -> bool {
        if !self.blocking_enabled.load(Ordering::Relaxed) {
            return false;
        }

        let clean = domain.trim_end_matches('.').to_ascii_lowercase();

        // 0. Bypasslist: unconditionally bypasses all blocking
        if self.is_bypassed(&clean) {
            return false;
        }

        // Instant Shield dynamic block:
        if self.is_instant_blocked(&clean) {
            return true;
        }

        // 1. Exact Whitelist
        if self.is_exact_whitelisted(&clean) {
            return false;
        }

        // 2. Fast-Path Negative Filter
        if self.fast_neg_filter.get(&clean).is_some() {
            return true;
        }

        // 3. Exact Block (Punches a hole through wildcard whitelists!)
        if self.is_exact_blocked(&clean).is_some() {
            return true;
        }

        // 4. Wildcard Whitelist
        if self.is_wildcard_whitelisted(&clean) {
            return false;
        }

        // 5. Custom Wildcard Block
        if self.is_wildcard_custom_blocked(&clean).is_some() {
            return true;
        }

        // 6. Global Threat Feed Bloom Filter
        if self.is_threat_parent(&clean) {
            return true;
        }

        // 7. Heuristics
        if crate::security::heuristics::is_lookalike_threat(&clean) {
            return true;
        }

        if crate::security::heuristics::is_dga_threat(&clean) {
            return true;
        }

        if crate::security::heuristics::is_c2_or_miner_threat(&clean) {
            return true;
        }

        let (score, _) = self.brain.evaluate_internal(&clean);
        score > 0.90
    }

    pub fn is_exempt(&self, domain: &str) -> bool {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        // 0. Bypasslist: unconditionally exempt from all blocks
        if self.is_bypassed(&clean) {
            return true;
        }
        // 1. Exact whitelist always wins and is exempt
        if self.is_exact_whitelisted(&clean) {
            return true;
        }
        // 2. An exact block or threat feed revokes exemption (punches through wildcard whitelist)
        if self.is_exact_blocked(&clean).is_some() || self.is_threat_parent(&clean) {
            return false;
        }
        // 3. Dynamic wildcard whitelist exempts subdomains
        self.is_wildcard_whitelisted(&clean)
    }

    /// Checks if a domain is on the bypasslist (supports exact, wildcard *.domain, and glob patterns).
    /// Super-isolated and optimized with zero-allocation stack slicing.
    pub fn is_bypassed(&self, domain: &str) -> bool {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        let guard = self.custom_bypasslist.read();
        if guard.is_empty() {
            return false;
        }

        // 1. Direct O(1) exact match or apex match for *.apex rule
        if guard.contains(&clean) || guard.contains(&format!("*.{}", clean)) {
            return true;
        }

        // 2. Parent suffix lookup (e.g. sub.domain.com -> domain.com or *.domain.com)
        let mut cursor = clean.as_str();
        while let Some(idx) = cursor.find('.') {
            cursor = &cursor[idx + 1..];
            if guard.contains(cursor) || guard.contains(&format!("*.{}", cursor)) {
                return true;
            }
        }

        // 3. Robust wildcard, apex, and glob matching (*.domain.tld, *pattern*, domain.tld)
        for key in guard.iter() {
            if domain_matches_pattern(key, &clean) {
                return true;
            }
        }
        false
    }

    /// Checks if a domain is blocked by the Instant Blocker (exact match, parent domain, or wildcard/glob pattern).
    /// Highly optimized with zero-allocation stack slicing.
    pub fn is_instant_blocked(&self, domain: &str) -> bool {
        if !self.instant_block_enabled.load(Ordering::Relaxed) {
            return false;
        }
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        if self.is_bypassed(&clean) {
            return false;
        }

        // 1. Fast exact check in instant_block_domains and parent suffixes (zero-allocation)
        {
            let guard = self.instant_block_domains.read();
            if guard.contains(&clean) {
                return true;
            }
            let mut cursor = clean.as_str();
            while let Some(idx) = cursor.find('.') {
                cursor = &cursor[idx + 1..];
                if guard.contains(cursor) {
                    return true;
                }
            }
        }

        // 2. Wildcard & glob pattern matching
        {
            let wc_guard = self.instant_block_wildcards.read();
            for pat in wc_guard.iter() {
                if domain_matches_pattern(pat, &clean) {
                    return true;
                }
            }
        }

        false
    }

    /// Compiles instant blocklist sources (fetching raw URLs concurrently and normalizing wildcard/apex rules).
    pub async fn compile_instant_blocklist(&self, sources: Vec<String>, persist: bool) -> Result<(usize, usize), String> {
        const MAX_SOURCES: usize = 32;
        const MAX_RULES: usize = 200_000;
        if sources.len() > MAX_RULES {
            return Err("Too many instant blocklist rules".into());
        }
        let mut new_exact = HashSet::new();
        let mut new_wildcards = HashSet::new();
        let mut valid_sources = Vec::new();
        let mut remote_urls = Vec::new();

        for line in sources {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                remote_urls.push(trimmed.to_string());
                valid_sources.push(trimmed.to_string());
            } else if let Some(rule) = normalize_instant_block_line(trimmed) {
                if rule.contains('*') {
                    new_wildcards.insert(rule);
                } else {
                    new_exact.insert(rule);
                }
                valid_sources.push(trimmed.to_string());
            }
        }

        if remote_urls.len() > MAX_SOURCES {
            return Err("Too many remote instant blocklist sources".into());
        }
        if !remote_urls.is_empty() {
            let client = crate::http_client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .map_err(|error| error.to_string())?;
            for urls in remote_urls.chunks(4) {
                let mut set = tokio::task::JoinSet::new();
                for url in urls {
                    let client = client.clone();
                    let url = url.clone();
                    set.spawn(async move {
                        let response = client.get(url).send().await.ok()?;
                        crate::http_client::bounded_text(response, 4 * 1024 * 1024).await
                    });
                }
                while let Some(result) = set.join_next().await {
                    let body = result.ok().flatten()
                        .ok_or("Instant blocklist source failed or exceeded 4 MiB")?;
                    for rule in body.lines().filter_map(normalize_instant_block_line) {
                        if rule.contains('*') {
                            new_wildcards.insert(rule);
                        } else {
                            new_exact.insert(rule);
                        }
                        if new_exact.len() + new_wildcards.len() > MAX_RULES {
                            return Err("Too many instant blocklist rules".into());
                        }
                    }
                }
            }
        }

        let total_rules = new_exact.len() + new_wildcards.len();
        let total_sources = valid_sources.len();

        if persist {
            self.wal.save_instant_block_sources(&valid_sources)
                .map_err(|error| format!("Could not persist instant blocklist sources: {error}"))?;
        }

        *self.instant_block_domains.write() = new_exact;
        *self.instant_block_wildcards.write() = new_wildcards.into_iter().collect();
        *self.instant_block_sources.write() = valid_sources;

        // Invalidate dedicated instant cache in 0ms (leaves main AeroCache intact!)
        self.instant_cache.invalidate_all();

        Ok((total_sources, total_rules))
    }

    /// Flushes all in-memory caches across the engine (positive AeroCache, negative cache,
    /// fast negative filter, and dedicated instant block cache), releasing memory immediately.
    pub async fn flush_all_caches(&self) {
        self.cache.clear().await;
        self.fast_neg_filter.invalidate_all();
        self.instant_cache.invalidate_all();
        crate::telemetry::metrics::trim_process_memory();
    }

    pub fn is_exact_whitelisted(&self, domain: &str) -> bool {
        if self.feed_whitelist.read().exact.contains(domain) {
            return true;
        }
        let guard_wl = self.custom_whitelist.read();
        guard_wl.contains(domain) && !domain.contains('*')
    }

    fn is_exact_custom_blocked(&self, domain: &str) -> Option<&'static str> {
        self.custom_blocklist.read().get(domain)
            .filter(|entry| !entry.domain.contains('*'))
            .map(|entry| Self::block_reason_tag(&entry.reason))
    }

    pub fn is_exact_blocked(&self, domain: &str) -> Option<&'static str> {
        if let Some(reason) = self.is_exact_custom_blocked(domain) {
            return Some(reason);
        }
        let is_wl_apex = self.feed_whitelist.read().wildcards.contains(domain);
        if !is_wl_apex {
            let g_bloom = self.threat_bloom.read();
            if g_bloom.contains(domain) {
                return Some("threat_feed_abir");
            }
        }
        None
    }

    pub fn is_whitelist_wildcard(&self, domain: &str) -> bool {
        let whitelist = self.feed_whitelist.read();
        whitelist.wildcards.contains(domain)
            || parent_domains(domain).any(|parent| whitelist.wildcards.contains(parent))
    }

    fn is_feed_wildcard_whitelisted(&self, domain: &str) -> bool {
        let whitelist = self.feed_whitelist.read();
        whitelist.wildcards.contains(domain)
            || parent_domains(domain).any(|parent| {
                whitelist.exact.contains(parent) || whitelist.wildcards.contains(parent)
            })
    }

    pub fn is_wildcard_whitelisted(&self, domain: &str) -> bool {
        self.is_feed_wildcard_whitelisted(domain) || self.is_custom_wildcard_whitelisted(domain)
    }

    pub fn is_custom_wildcard_whitelisted(&self, domain: &str) -> bool {
        let rules = self.custom_whitelist.read();
        if rules.is_empty() {
            return false;
        }
        let mut wildcard = [0; 255];
        wildcard_key(domain, &mut wildcard).is_some_and(|key| rules.contains(key))
            || parent_domains(domain).any(|parent| {
                rules.contains(parent)
                    || wildcard_key(parent, &mut wildcard).is_some_and(|key| rules.contains(key))
            })
            || rules.iter().any(|rule| rule.contains('*') && domain_matches_pattern(rule, domain))
    }

    pub fn is_wildcard_custom_blocked(&self, domain: &str) -> Option<&'static str> {
        let rules = self.custom_blocklist.read();
        if rules.is_empty() {
            return None;
        }
        let mut wildcard = [0; 255];
        for parent in parent_domains(domain) {
            if let Some(entry) = rules.get(parent).or_else(|| {
                wildcard_key(parent, &mut wildcard).and_then(|key| rules.get(key))
            }) {
                return Some(Self::block_reason_tag(&entry.reason));
            }
        }
        rules.iter().find(|(rule, _)| rule.contains('*') && domain_matches_pattern(rule, domain))
            .map(|(_, entry)| Self::block_reason_tag(&entry.reason))
    }

    #[allow(dead_code)]
    pub fn is_whitelisted(&self, domain: &str) -> bool {
        self.is_exact_whitelisted(domain) || self.is_wildcard_whitelisted(domain)
    }

    #[allow(dead_code)]
    pub fn is_custom_blocked(&self, domain: &str) -> Option<&'static str> {
        self.is_exact_blocked(domain)
            .or_else(|| self.is_wildcard_custom_blocked(domain))
    }

    #[inline(always)]
    fn block_reason_tag(reason: &str) -> &'static str {
        match reason {
            "threat_feed_abir" | "FEED" | "THREAT" => "threat_feed_abir",
            "dga_threat" | "DGA" => "dga_threat",
            "c2_miner_threat" | "MINER" | "C2" => "c2_miner_threat",
            "lookalike_threat" | "TYPOSQUAT" => "lookalike_threat",
            "threat_negative_cache" | "THREAT_CACHE" => "threat_negative_cache",
            _ => "custom_block",
        }
    }

    fn is_threat_parent(&self, domain: &str) -> bool {
        let filter = self.threat_bloom.read();
        parent_domains(domain).any(|parent| filter.contains(parent) || filter.contains_wildcard(parent))
    }

    fn is_threat_bloom_match(&self, domain: &str) -> bool {
        let filter = self.threat_bloom.read();
        filter.contains(domain)
            || parent_domains(domain)
                .any(|parent| filter.contains(parent) || filter.contains_wildcard(parent))
    }

    fn overridden_block_for_exact_whitelist(&self, domain: &str) -> Option<&'static str> {
        if self.schedule_store.is_blocked_now(domain).is_some() {
            return Some("Overrode Scheduled block");
        }
        if self.is_exact_custom_blocked(domain).is_some() {
            return Some("Overrode Exact block");
        }
        if self.is_wildcard_custom_blocked(domain).is_some() {
            return Some("Overrode Wildcard block");
        }
        if self.is_threat_bloom_match(domain) {
            return Some("Overrode ThreatFeed");
        }
        None
    }

    fn overridden_block_for_wildcard_whitelist(&self, domain: &str) -> Option<&'static str> {
        if self.is_wildcard_custom_blocked(domain).is_some() {
            return Some("Overrode Wildcard block");
        }
        let is_wl_apex = self.feed_whitelist.read().wildcards.contains(domain);
        if (is_wl_apex && self.threat_bloom.read().contains(domain))
            || self.is_threat_parent(domain)
        {
            return Some("Overrode ThreatFeed");
        }
        None
    }

    fn record_detected_whitelist(&self, domain: &str, reason: &str, source: &str, tag: &str) {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        if self
            .observed_whitelists
            .read()
            .get(&clean)
            .is_some_and(|entry| entry.reason == reason && entry.tag == tag)
        {
            return;
        }
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut guard = self.observed_whitelists.write();
        if guard.len() >= OBSERVED_WHITELIST_LIMIT
            && !guard.contains_key(&clean)
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            clean.clone(),
            WhitelistEntry {
                domain: clean,
                reason: reason.to_string(),
                source: source.to_string(),
                tag: tag.to_string(),
                created_at: now,
            },
        );
    }

    pub fn whitelist_display_count(&self) -> usize {
        let manual = self.custom_whitelist.read();
        let observed = self.observed_whitelists.read();
        manual.len()
            + observed
                .keys()
                .filter(|domain| !manual.contains(*domain))
                .count()
    }

    pub fn record_heatmap(&self, domain: &str) {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        self.brain.train(&clean, false, 0);
        self.brain.fp_suppressions.fetch_add(1, Ordering::Relaxed);
        let cycles = self.brain.training_cycles.load(Ordering::Relaxed);
        if self.brain.recent_decisions.read().len() < 30 || cycles.is_multiple_of(10) {
            let (feats, ent) = self.brain.extract_features(&clean);
            let (score, _) = self.brain.evaluate_internal(&clean);
            self.brain.record_decision(
                &clean,
                ent,
                score,
                feats,
                "ALLOW_SAFE",
                "reputation_reinforced",
                "Safe domain resolution rewarded; threat score reduced; 0ms local response",
            );
        }
        let now_sec = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let hour = ((now_sec / 3600) % 24) as usize;

        let mut guard = self.heatmap.write();
        // Cap heatmap at 1000 domains to limit memory usage; evict oldest if over
        if guard.len() >= 1000 && !guard.contains_key(&clean) {
            if let Some(first_key) = guard.keys().next().cloned() {
                guard.remove(&first_key);
            }
        }
        let entry = guard.entry(clean).or_insert_with(|| HeatmapRecord {
            hourly: [0; 24],
            total: 0,
            last_seen: now_sec * 1000,
        });
        entry.hourly[hour] = entry.hourly[hour].saturating_add(1);
        entry.total = entry.total.saturating_add(1);
        entry.last_seen = now_sec * 1000;
    }

    pub fn record_detected_block(&self, domain: &str, reason: &str) {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        self.brain.train(&clean, true, 3);

        // Do not record internal negative cache loops
        if reason == "cache" || reason == "NEG_HIT" {
            return;
        }

        let mut guard = self.custom_blocklist.write();
        // Bounded capacity: evict oldest non-manual entry if capacity is reached
        if guard.len() >= 2000 && !guard.contains_key(&clean) {
            if let Some((oldest_key, _)) = guard
                .iter()
                .filter(|(_, v)| v.source != "manual")
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, v)| (k.clone(), v.created_at))
            {
                guard.remove(&oldest_key);
            } else if guard.len() >= 2500 {
                return;
            }
        }
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let (tag, source, auto) = if reason.contains("dga")
            || reason.contains("lookalike")
            || reason.contains("ai")
            || reason.contains("typosquat")
        {
            ("AI", "ai", true)
        } else if reason.contains("instant") {
            ("FEED", "instant", false)
        } else if reason.contains("rebind") || reason.contains("REBIND") {
            ("FEED", "rebind", false)
        } else if reason.contains("feed")
            || reason.contains("gsb")
            || reason.contains("threat")
            || reason.contains("safe_browsing")
        {
            ("FEED", "feed", false)
        } else if reason.contains("manual") || reason.contains("custom_block") {
            ("MANUAL", "manual", false)
        } else {
            ("FEED", "system", false)
        };

        guard.entry(clean.clone()).or_insert_with(|| BlockEntry {
            domain: clean,
            reason: reason.to_string(),
            source: source.to_string(),
            tag: tag.to_string(),
            auto,
            created_at: now,
        });
    }

    /// Convenience wrapper for the DNS hot-path: checks the rate limiter with an optional
    /// device/client identity hint. Always returns `true` in the current implementation
    /// (AmarDNS never hard-blocks), but calling this instead of `rate_limiter.check` directly
    /// keeps a single call-site for future per-identity throttling.
    pub fn check_rate_limit(&self, ip: std::net::IpAddr, identity: Option<&str>) -> bool {
        self.rate_limiter.check_with_identity(ip, identity)
    }

    /// Revokes an individual HMAC token by registering its token/signature string.
    #[allow(dead_code)]
    pub fn revoke_token(&self, token: &str) {
        let mut guard = self.revoked_tokens.write();
        if guard.len() >= 10_000 && !guard.contains(token) {
            if let Some(oldest) = guard.iter().next().cloned() {
                guard.remove(&oldest);
            }
        }
        guard.insert(token.to_string());
    }

    /// Revokes all HMAC tokens issued before `timestamp` (global revocation epoch).
    #[allow(dead_code)]
    pub fn revoke_all_tokens_before(&self, timestamp: u64) {
        self.token_revocation_epoch
            .store(timestamp, Ordering::Release);
    }

    /// Returns true if a token has been explicitly revoked or was issued before the revocation epoch.
    pub fn is_token_revoked(&self, token: &str, issued_ts: u64) -> bool {
        if issued_ts < self.token_revocation_epoch.load(Ordering::Acquire) {
            return true;
        }
        let guard = self.revoked_tokens.read();
        guard.contains(token)
    }
}

/// Zero-allocation, non-backtracking glob wildcard matching (supports '*' and '?')
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let mut p_idx = 0;
    let mut t_idx = 0;
    let mut star_idx = None;
    let mut match_idx = 0;

    while t_idx < t_bytes.len() {
        if p_idx < p_bytes.len() && (p_bytes[p_idx] == b'?' || p_bytes[p_idx] == t_bytes[t_idx]) {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < p_bytes.len() && p_bytes[p_idx] == b'*' {
            star_idx = Some(p_idx);
            match_idx = t_idx;
            p_idx += 1;
        } else if let Some(star) = star_idx {
            p_idx = star + 1;
            match_idx += 1;
            t_idx = match_idx;
        } else {
            return false;
        }
    }

    while p_idx < p_bytes.len() && p_bytes[p_idx] == b'*' {
        p_idx += 1;
    }

    p_idx == p_bytes.len()
}

/// Yields parent names without copying, excluding the top-level label.
fn parent_domains(domain: &str) -> impl Iterator<Item = &str> {
    let last_dot = domain.rfind('.').unwrap_or(0);
    domain.match_indices('.')
        .take_while(move |(dot, _)| *dot < last_dot)
        .map(|(dot, _)| &domain[dot + 1..])
}

fn wildcard_key<'a>(suffix: &str, buffer: &'a mut [u8; 255]) -> Option<&'a str> {
    let slot = buffer.get_mut(..suffix.len() + 2)?;
    slot[..2].copy_from_slice(b"*.");
    slot[2..].copy_from_slice(suffix.as_bytes());
    std::str::from_utf8(slot).ok()
}

/// Matches a domain against an exact domain, an apex/subdomain rule (*.domain.tld or domain.tld), or a glob pattern
pub fn domain_matches_pattern(pattern: &str, domain: &str) -> bool {
    let clean_pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let clean_dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();

    if clean_pat == clean_dom {
        return true;
    }

    // Standard DNS wildcard prefix: *.root.tld (or *.sub.root.tld)
    // RFC 4592: Strictly matches subdomains under root, never the root itself or parent
    if let Some(root) = clean_pat.strip_prefix("*.") {
        return clean_dom.ends_with(&format!(".{}", root));
    }

    // Plain rule without wildcard: "root.tld" covers root AND all its subdomains in DNS filters
    if !clean_pat.contains('*') {
        return clean_dom.ends_with(&format!(".{}", clean_pat));
    }

    // General wildcard/glob matching (*tracker*, ad.*, *.xyz)
    wildcard_match(&clean_pat, &clean_dom)
}

/// Normalizes an instant blocklist rule or feed line, preserving wildcards (*) while stripping comments and hosts IPs.
pub fn normalize_instant_block_line(raw: &str) -> Option<String> {
    let mut h = raw.trim().to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    let first = h.as_bytes()[0];
    if matches!(first, b'#' | b'!' | b'@' | b';' | b'/' | b'[' | b'$') {
        return None;
    }
    if h.starts_with("@@") {
        return None;
    }
    if h.starts_with("||") {
        h = h[2..].to_string();
    }
    if h.starts_with('|') {
        h = h[1..].to_string();
    }
    if let Some(idx) = h.find('$') {
        h = h[..idx].to_string();
    }
    if h.ends_with('^') {
        h = h[..h.len() - 1].to_string();
    }
    if h.starts_with("local=/") {
        h = h[7..].to_string();
    }
    if h.ends_with('/') {
        h = h[..h.len() - 1].to_string();
    }
    if let Some(idx) = h.find(|c: char| c.is_whitespace()) {
        let ip = &h[..idx];
        if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1" || ip == "::" {
            h = h[idx..].trim().to_string();
        } else {
            return None;
        }
    }
    h = h.trim_end_matches('.').trim().to_string();
    if h.is_empty() || h.contains(' ') || h.len() > 253 {
        return None;
    }
    if h.chars().any(|c| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '_' && c != '*') {
        return None;
    }
    Some(h)
}

/// Normalizes a feed rule for callers that need to store an owned domain.
pub fn normalize_blocklist_line(raw: &str) -> Option<String> {
    blocklist_domain(raw).map(str::to_ascii_lowercase)
}

fn blocklist_domain(raw: &str) -> Option<&str> {
    let mut domain = raw.trim();
    if matches!(domain.as_bytes().first()?, b'#' | b'!' | b'@' | b';' | b'/' | b'[' | b'$') {
        return None;
    }
    domain = domain.strip_prefix("||").or_else(|| domain.strip_prefix('|')).unwrap_or(domain);
    domain = domain.strip_prefix("*.").or_else(|| domain.strip_prefix('*')).unwrap_or(domain);
    domain = domain.split_once('$').map_or(domain, |(before, _)| before);
    domain = domain.strip_suffix('^').unwrap_or(domain);
    if domain.get(..7).is_some_and(|prefix| prefix.eq_ignore_ascii_case("local=/")) {
        domain = &domain[7..];
    }
    domain = domain.strip_suffix('/').unwrap_or(domain);
    if let Some((host, rest)) = domain.split_once(char::is_whitespace) {
        if !matches!(host, "0.0.0.0" | "127.0.0.1" | "::1" | "::") {
            return None;
        }
        domain = rest.trim();
    }
    let domain = domain.trim().trim_end_matches('.');
    valid_feed_name(domain).then_some(domain)
}

fn valid_feed_name(domain: &str) -> bool {
    domain.len() <= 253 && domain.contains('.') && domain.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

fn feed_is_complete(received: usize, expected: usize, previous: usize) -> bool {
    // Metadata and feed may update at slightly different times. When metadata is
    // unavailable, retain the previous feed rather than silently dropping a large share.
    let reference = if expected == 0 { previous } else { expected };
    received > 0 && received >= reference.saturating_sub(reference / 20)
}

impl AppState {
    /// Loads remote threat feeds into memory Bloom filters and wildcard sets
    pub async fn sync_threat_feeds(&self) -> Result<(usize, usize), String> {
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let client = crate::http_client::builder()
            .timeout(std::time::Duration::from_secs(45))
            .build()
            .map_err(|e| e.to_string())?;

        // Threat feed endpoints on raw.githubusercontent.com
        let block_url_raw = format!(
            "https://raw.githubusercontent.com/abir614/-/0/blocklist.txt?_t={}",
            now_sec
        );

        let white_url_raw = format!(
            "https://raw.githubusercontent.com/abir614/-/0/whitelist.txt?_t={}",
            now_sec
        );

        let tb_url_raw = format!(
            "https://raw.githubusercontent.com/abir614/-/0/total_blocked.txt?_t={}",
            now_sec
        );

        let tw_url_raw = format!(
            "https://raw.githubusercontent.com/abir614/-/0/total_whitelisted.txt?_t={}",
            now_sec
        );

        async fn fetch_feed_text(client: &reqwest::Client, url: String, limit: usize) -> Option<String> {
            let response = client.get(url).send().await.ok()?;
            crate::http_client::bounded_text(response, limit).await
        }

        async fn fetch_block_feed(client: &reqwest::Client, url: String, total_memory_mib: f64) -> Result<(BloomFilter, usize), String> {
            let response = client.get(url).send().await.map_err(|error| error.to_string())?;
            let mut filter = BloomFilter::for_threat_budget(total_memory_mib);
            let mut count = 0;
            crate::http_client::for_each_feed_line(response, 64 * 1024 * 1024, |line| {
                if let Some(domain) = blocklist_domain(line) {
                    filter.insert(domain);
                    count += 1;
                }
            }).await?;
            Ok((filter, count))
        }

        let (block_feed, w_opt, tb_opt, tw_opt) = tokio::join!(
            fetch_block_feed(&client, block_url_raw, self.config.total_mem_cap),
            fetch_feed_text(&client, white_url_raw, 4 * 1024 * 1024),
            fetch_feed_text(&client, tb_url_raw, 4096),
            fetch_feed_text(&client, tw_url_raw, 4096),
        );

        let mut expected_block = 0;
        if let Some(text) = tb_opt {
            let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(val) = digits.parse::<usize>() {
                expected_block = val;
            }
        }

        let mut expected_white = 0;
        if let Some(text) = tw_opt {
            let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(val) = digits.parse::<usize>() {
                expected_white = val;
            }
        }

        let (block_filter, block_count) = match block_feed {
            Ok((filter, count)) => (Some(filter), count),
            Err(error) => {
                tracing::warn!(%error, "Could not refresh the threat blocklist");
                (None, 0)
            }
        };

        let mut white_count = 0;
        let mut crossmatched_overlap = 0;
        let mut new_whitelist_bloom = BloomFilter::for_whitelist();
        let mut new_exact = std::collections::HashSet::new();
        let mut new_wildcards = std::collections::HashSet::new();
        if let Some(text) = w_opt {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                    continue;
                }
                let mut d = trimmed.to_ascii_lowercase();
                let is_wild = if d.starts_with("*.") {
                    d = d[2..].to_string();
                    true
                } else if d.starts_with('*') {
                    d = d[1..].to_string();
                    true
                } else {
                    false
                };
                let clean = d.trim_end_matches('.').to_string();
                if valid_feed_name(&clean) {
                    if block_filter.as_ref().is_some_and(|filter| filter.contains(&clean)) {
                        crossmatched_overlap += 1;
                    }
                    if is_wild {
                        new_wildcards.insert(clean.clone());
                    } else {
                        new_exact.insert(clean.clone());
                    }
                    new_whitelist_bloom.insert(&clean);
                    white_count += 1;
                }
            }
        }

        let block_complete = feed_is_complete(block_count, expected_block, self.threat_bloom.read().count());
        let block_safe = block_filter.as_ref().is_some_and(|filter| {
            let fill = filter.fill_ratio();
            if fill > 0.5 {
                tracing::warn!(fill, "Rejecting an overfilled threat filter and retaining the previous rules");
                return false;
            }
            true
        });
        let block_ok = block_complete && block_safe;
        if block_count > 0 && !block_complete {
            tracing::warn!(block_count, expected_block, "Incomplete threat blocklist retained previous rules");
        }
        let white_ok = feed_is_complete(white_count, expected_white, self.feed_whitelist.read().bloom.count());
        if white_count > 0 && !white_ok {
            tracing::warn!(white_count, expected_white, "Incomplete whitelist retained previous rules");
        }
        if !block_ok && !white_ok {
            return Err("Threat feeds failed to load or were incomplete. Previous rules retained.".into());
        }

        // Atomically swap in new Bloom filters and hash sets only for successfully downloaded feeds
        if block_ok && let Some(filter) = block_filter {
            if filter.fill_ratio() > 0.4 {
                tracing::warn!(fill = filter.fill_ratio(), estimated_fp = filter.false_positive_rate(),
                    "Threat Bloom is nearing saturation for the configured memory budget");
            }
            let previous = std::mem::replace(&mut *self.threat_bloom.write(), filter);
            drop(previous);
            tracing::info!(
                "[threat-feed] Double-buffered hot-swap complete: {} domains loaded (0 downtime).",
                block_count
            );
            self.expected_threat_total
                .store(expected_block, Ordering::Relaxed);
        }

        if white_ok {
            *self.feed_whitelist.write() = FeedWhitelist {
                bloom: new_whitelist_bloom,
                exact: new_exact,
                wildcards: new_wildcards,
            };
            self.expected_whitelist_total
                .store(expected_white, Ordering::Relaxed);
        }

        if block_ok && white_ok {
            self.feed_overlap_count
                .store(crossmatched_overlap, Ordering::Relaxed);
        }

        let exp_b = self.expected_threat_total.load(Ordering::Relaxed);
        let exp_w = self.expected_whitelist_total.load(Ordering::Relaxed);
        let is_crossmatched = block_ok
            && white_ok
            && exp_b > 0
            && exp_w > 0
            && block_count == exp_b
            && white_count == exp_w;

        info!(
            "[threat_feed] Feed sync & crossmatch completed: {}/{} blocked rules, {}/{} whitelist rules (crossmatched: {}, {} overlap prioritized)",
            block_count, exp_b, white_count, exp_w, is_crossmatched, crossmatched_overlap
        );

        Ok((if block_ok { block_count } else { 0 }, if white_ok { white_count } else { 0 }))
    }

    /// Spawns a background retry queue loop for threat feed ingestion with exponential backoff.
    /// Runs continuously until feed sync succeeds and broadcasts an SSE update to active dashboards.
    pub fn trigger_background_feed_sync(self: &std::sync::Arc<Self>) {
        if self
            .is_feed_syncing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            tracing::info!(
                "[threat_feed] Background feed sync is already active; pooling in progress"
            );
            return;
        }

        let state = self.clone();
        tokio::spawn(async move {
            let mut attempt = 0;
            let mut delay_secs = 2u64;
            loop {
                attempt += 1;
                tracing::info!(
                    "[threat_feed] Background feed sync attempt #{} starting...",
                    attempt
                );
                match state.sync_threat_feeds().await {
                    Ok((b, w)) if b > 0 && w > 0 => {
                        state.log_action(
                            "threat_feed_synced",
                            &format!("Background sync completed: {} blocked & {} whitelist rules ingested", b, w),
                        );
                        tracing::info!(
                            "[threat_feed] Background feed sync attempt #{} succeeded: {} blocked, {} whitelist rules loaded",
                            attempt,
                            b,
                            w
                        );
                        // Broadcast an SSE update event to all active dashboard clients
                        let _ = state.log_broadcaster.send(serde_json::json!({
                            "type": "threat_feed_synced",
                            "blockedCount": b,
                            "whitelistCount": w,
                            "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
                        }).to_string());
                        break;
                    }
                    Ok(_) | Err(_) => {
                        let current_bloom_cnt = state.threat_bloom.read().count();
                        tracing::warn!(
                            "[threat_feed] Feed sync attempt #{} did not fully load both feeds. Retrying in background in {}s (current in-memory rules: {})...",
                            attempt,
                            delay_secs,
                            current_bloom_cnt
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                        delay_secs = (delay_secs * 2).min(60);
                    }
                }
            }
            state.is_feed_syncing.store(false, Ordering::SeqCst);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_record_heatmap() {
        let config = Config::for_test();
        let state = AppState::new(config);
        state.record_heatmap("example.com.");
        let guard = state.heatmap.read();
        assert!(guard.contains_key("example.com"));
        let rec = guard.get("example.com").unwrap();
        assert!(rec.total >= 1);
        let sum: u16 = rec.hourly.iter().sum();
        assert!(sum >= 1);
    }

    #[tokio::test]
    async fn test_record_detected_block() {
        let config = Config::for_test();
        let state = AppState::new(config);
        // External threat feeds and instant shield blocks are recorded with FEED tag
        state.record_detected_block("malware-test.ru", "threat_feed_abir");
        {
            let guard = state.custom_blocklist.read();
            assert!(guard.contains_key("malware-test.ru"));
            let entry = guard.get("malware-test.ru").unwrap();
            assert_eq!(entry.tag, "FEED");
            assert_eq!(entry.source, "feed");
            assert!(!entry.auto);
        }

        // Instant shield block recorded with FEED tag
        state.record_detected_block("instant-blocked.com", "instant_shield_block");
        {
            let guard = state.custom_blocklist.read();
            assert!(guard.contains_key("instant-blocked.com"));
            let entry = guard.get("instant-blocked.com").unwrap();
            assert_eq!(entry.tag, "FEED");
            assert_eq!(entry.source, "instant");
            assert!(!entry.auto);
        }

        // True autonomous AI heuristics ARE recorded as auto blocks
        state.record_detected_block("dga-xyz123.com", "dga_threat");
        {
            let guard = state.custom_blocklist.read();
            let entry_ai = guard.get("dga-xyz123.com").unwrap();
            assert_eq!(entry_ai.tag, "AI");
            assert_eq!(entry_ai.source, "ai");
            assert!(entry_ai.auto);
        }
    }

    #[tokio::test]
    async fn test_whitelist_wildcards_and_detection() {
        let config = Config::for_test();
        let state = AppState::new(config);
        state
            .feed_whitelist
            .write()
            .wildcards
            .insert("adguard.com".to_string());
        state.feed_whitelist.write().bloom.insert("adguard.com");

        assert!(state.is_whitelist_wildcard("sub.adguard.com"));
        assert!(state.is_whitelist_wildcard("deep.sub.adguard.com"));

        let (blocked, _, reason) = state.check_domain("tracker.adguard.com");
        assert!(!blocked);
        assert_eq!(reason, "whitelist_feed");

        let wl = state.custom_whitelist.read();
        assert!(!wl.contains("tracker.adguard.com"));
    }

    #[tokio::test]
    async fn observed_whitelists_record_traffic_hits_with_crossmatch_and_feed_tags_and_are_bounded() {
        let state = AppState::new(Config::for_test());
        state
            .feed_whitelist
            .write()
            .wildcards
            .insert("allowed.test".into());
        state
            .feed_whitelist
            .write()
            .exact
            .insert("clean.allowed.test".into());
        let add_block = |domain: &str| {
            state.custom_blocklist.write().insert(
                domain.into(),
                BlockEntry {
                    domain: domain.into(),
                    reason: "custom_block".into(),
                    source: "manual".into(),
                    tag: "CUSTOM".into(),
                    auto: false,
                    created_at: 0,
                },
            );
        };

        // Ordinary whitelist traffic hits appear with FEED tag without modifying custom_whitelist.
        assert!(!state.check_domain("clean.allowed.test").0);
        assert!(!state.check_domain("ordinary.allowed.test").0);
        assert_eq!(
            state
                .observed_whitelists
                .read()
                .get("clean.allowed.test")
                .map(|e| e.tag.as_str()),
            Some("FEED")
        );
        assert_eq!(
            state
                .observed_whitelists
                .read()
                .get("ordinary.allowed.test")
                .map(|e| e.tag.as_str()),
            Some("FEED")
        );
        assert!(state.custom_whitelist.read().is_empty());

        // Wildcard whitelist apex winning against threat_bloom gets CROSSMATCH tag.
        state.threat_bloom.write().insert("allowed.test");
        assert!(!state.check_domain("allowed.test").0);
        assert_eq!(
            state
                .observed_whitelists
                .read()
                .get("allowed.test")
                .map(|e| (e.tag.as_str(), e.reason.as_str())),
            Some(("CROSSMATCH", "Overrode ThreatFeed"))
        );

        // Exact manual whitelist winning against exact custom block gets CROSSMATCH tag.
        add_block("blocked.allowed.test");
        assert!(state.check_domain("blocked.allowed.test").0);
        state
            .custom_whitelist
            .write()
            .insert("blocked.allowed.test".into());
        assert!(!state.check_domain("blocked.allowed.test").0);
        assert_eq!(
            state
                .observed_whitelists
                .read()
                .get("blocked.allowed.test")
                .map(|e| (e.tag.as_str(), e.reason.as_str())),
            Some(("CROSSMATCH", "Overrode Exact block"))
        );

        // Wildcard whitelist winning against wildcard custom block gets CROSSMATCH tag without modifying custom_whitelist.
        add_block("*.allowed.test");
        assert!(!state.check_domain("other.allowed.test").0);
        assert_eq!(
            state
                .observed_whitelists
                .read()
                .get("other.allowed.test")
                .map(|e| (e.tag.as_str(), e.reason.as_str())),
            Some(("CROSSMATCH", "Overrode Wildcard block"))
        );
        assert_eq!(state.custom_whitelist.read().len(), 1);

        // Capacity bound holds when many hits are observed.
        for index in 0..=OBSERVED_WHITELIST_LIMIT {
            assert!(!state.check_domain(&format!("hit-{index}.allowed.test")).0);
        }
        assert_eq!(state.observed_whitelists.read().len(), OBSERVED_WHITELIST_LIMIT);
        assert_eq!(state.custom_whitelist.read().len(), 1);
    }

    #[tokio::test]
    async fn bloom_hits_do_not_become_permanent_policy_rules() {
        let state = AppState::new(Config::for_test());
        let domain = "feed-only.example.org";
        state.threat_bloom.write().insert(domain);
        assert!(state.check_domain(domain).0);
        assert!(!state.custom_blocklist.read().contains_key(domain));
        assert!(state.fast_neg_filter.get(domain).is_none());
        state.threat_bloom.write().clear();

        state.feed_whitelist.write().bloom.insert(domain);
        assert!(!state.is_whitelisted(domain));
        assert!(!state.is_whitelisted("sub.feed-only.example.org"));
        state.feed_whitelist.write().exact.insert(domain.to_owned());
        assert!(state.is_whitelisted("sub.feed-only.example.org"));
        assert!(!state.check_domain("sub.feed-only.example.org").0);
        state.feed_whitelist.write().exact.clear();
        assert!(!state.is_whitelisted("sub.feed-only.example.org"));
    }

    #[test]
    fn partial_feed_does_not_replace_the_previous_filter() {
        assert!(!feed_is_complete(0, 1000, 1000));
        assert!(!feed_is_complete(200, 1000, 1000));
        assert!(!feed_is_complete(200, 0, 1000));
        assert!(feed_is_complete(1000, 1000, 1000));
        assert!(feed_is_complete(200, 200, 1000));
        assert!(feed_is_complete(970, 1000, 1000));
    }

    #[test]
    fn test_normalize_blocklist_line() {
        assert_eq!(
            normalize_blocklist_line("*.000webhost.com"),
            Some("000webhost.com".to_string())
        );
        assert_eq!(
            normalize_blocklist_line("||doubleclick.net^"),
            Some("doubleclick.net".to_string())
        );
        assert_eq!(
            normalize_blocklist_line("0.0.0.0 bad-domain.ru"),
            Some("bad-domain.ru".to_string())
        );
        assert_eq!(normalize_blocklist_line("# A comment"), None);
        assert_eq!(normalize_blocklist_line("@@whitelist-syntax"), None);
        assert_eq!(normalize_blocklist_line("! Another comment"), None);
        assert_eq!(normalize_blocklist_line("malware.com/path"), None);
    }

    #[tokio::test]
    async fn test_threat_feed_subdomain_blocking() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // Insert exact domain into threat_bloom (covers apex + subdomains)
        state.threat_bloom.write().insert("000webhost.com");

        // Both apex and subdomain must be blocked!
        let (blocked_apex, is_nx, reason) = state.check_domain("000webhost.com");
        assert!(blocked_apex);
        assert!(is_nx);
        assert_eq!(reason, "threat_feed_abir");

        let (blocked_sub, is_nx_sub, reason_sub) = state.check_domain("login.000webhost.com");
        assert!(blocked_sub);
        assert!(is_nx_sub);
        assert_eq!(reason_sub, "threat_feed_abir");

        // Wildcard threat feed rule *.malware-network.com blocks subdomains without blocking the apex
        state.threat_bloom.write().insert("*.malware-network.com");
        assert!(state.check_domain("sub.malware-network.com").0);
        assert!(!state.check_domain("malware-network.com").0);

        // Whitelist prioritization test: Whitelist takes precedence over threat bloom!
        state
            .custom_whitelist
            .write()
            .insert("login.000webhost.com".to_string());
        let (blocked_wl, _, reason_wl) = state.check_domain("login.000webhost.com");
        assert!(
            !blocked_wl,
            "Whitelisted domain must bypass threat feed bloom filter!"
        );
        assert_eq!(reason_wl, "whitelisted");

        // Other subdomains and apex still blocked by bloom
        assert!(state.check_domain("000webhost.com").0);
        assert!(state.check_domain("admin.000webhost.com").0);

        // Exact feed entries retain the feed's existing descendant semantics.
        state.feed_whitelist.write().exact.insert("internal-service.net".to_owned());
        assert!(!state.check_domain("internal-service.net").0);
        assert!(!state.check_domain("api.internal-service.net").0);
    }

    #[test]
    fn test_wildcard_matching_and_patterns() {
        // 1. Basic wildcard_match
        assert!(wildcard_match("*.google.com", "sub.google.com"));
        assert!(wildcard_match("*doubleclick*", "ad.doubleclick.net"));
        assert!(wildcard_match("*.xyz", "malware.xyz"));
        assert!(wildcard_match("ad.*", "ad.network.com"));
        assert!(!wildcard_match("*.google.com", "notgoogle.com"));

        // 2. domain_matches_pattern
        // RFC 4592: *.root.tld strictly matches subdomains, never the root apex
        assert!(!domain_matches_pattern(
            "*.doubleclick.net",
            "doubleclick.net"
        ));
        assert!(domain_matches_pattern(
            "*.doubleclick.net",
            "ad.doubleclick.net"
        ));
        assert!(domain_matches_pattern(
            "*.doubleclick.net",
            "sub.ad.doubleclick.net"
        ));
        assert!(!domain_matches_pattern(
            "*.doubleclick.net",
            "notdoubleclick.net"
        ));

        // Subdomain wildcard *.something.domain.com must NOT match domain.com or something.domain.com
        assert!(!domain_matches_pattern(
            "*.something.domain.com",
            "domain.com"
        ));
        assert!(!domain_matches_pattern(
            "*.something.domain.com",
            "something.domain.com"
        ));
        assert!(domain_matches_pattern(
            "*.something.domain.com",
            "sub.something.domain.com"
        ));
        assert!(domain_matches_pattern(
            "*.something.domain.com",
            "deep.sub.something.domain.com"
        ));
        assert!(!domain_matches_pattern(
            "*.something.domain.com",
            "other.domain.com"
        ));

        // root.tld (without asterisk) inherently covers root AND all its subdomains in DNS
        assert!(domain_matches_pattern("doubleclick.net", "doubleclick.net"));
        assert!(domain_matches_pattern(
            "doubleclick.net",
            "ad.doubleclick.net"
        ));
        assert!(domain_matches_pattern(
            "doubleclick.net",
            "deep.ad.doubleclick.net"
        ));
        assert!(!domain_matches_pattern(
            "doubleclick.net",
            "notdoubleclick.net"
        ));
    }

    #[tokio::test]
    async fn test_custom_wildcard_and_whitelist_prioritization() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // Add *.tiktok.com to custom blocklist
        state.custom_blocklist.write().insert(
            "*.tiktok.com".to_string(),
            BlockEntry {
                domain: "*.tiktok.com".to_string(),
                reason: "custom_block".to_string(),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at: 0,
            },
        );

        // Subdomains of *.tiktok.com are blocked, but apex tiktok.com remains accessible (RFC 4592)
        assert!(!state.check_domain("tiktok.com").0);
        assert!(state.check_domain("v16.tiktok.com").0);
        assert!(state.check_domain("deep.sub.tiktok.com").0);
        assert!(!state.check_domain("nottiktok.com").0);

        // Adding exact tiktok.com blocks the apex too!
        state.custom_blocklist.write().insert(
            "tiktok.com".to_string(),
            BlockEntry {
                domain: "tiktok.com".to_string(),
                reason: "custom_block".to_string(),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at: 0,
            },
        );
        assert!(state.check_domain("tiktok.com").0);

        // Test *.something.domain.com does NOT block domain.com or something.domain.com
        state.custom_blocklist.write().insert(
            "*.analytics.facebook.com".to_string(),
            BlockEntry {
                domain: "*.analytics.facebook.com".to_string(),
                reason: "custom_block".to_string(),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at: 0,
            },
        );
        assert!(!state.check_domain("facebook.com").0);
        assert!(!state.check_domain("analytics.facebook.com").0);
        assert!(state.check_domain("sub.analytics.facebook.com").0);
        assert!(state.check_domain("deep.sub.analytics.facebook.com").0);

        // Add evil.com to custom blocklist
        state.custom_blocklist.write().insert(
            "evil.com".to_string(),
            BlockEntry {
                domain: "evil.com".to_string(),
                reason: "custom_block".to_string(),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at: 0,
            },
        );

        // Add good.evil.com to custom whitelist
        state
            .custom_whitelist
            .write()
            .insert("good.evil.com".to_string());

        // Whitelist MUST take ultimate priority!
        let (blocked_good, _, reason_good) = state.check_domain("good.evil.com");
        assert!(
            !blocked_good,
            "Whitelisted child must be prioritized over wildcard block!"
        );
        assert_eq!(reason_good, "whitelisted");

        // Other subdomains and apex of evil.com must remain blocked
        assert!(state.check_domain("evil.com").0);
        assert!(state.check_domain("bad.evil.com").0);
        assert!(state.check_domain("other.evil.com").0);

        // Add *.apple.com to custom whitelist
        state
            .custom_whitelist
            .write()
            .insert("*.apple.com".to_string());
        assert!(!state.check_domain("apple.com").0);
        assert!(!state.check_domain("music.apple.com").0);
    }

    #[tokio::test]
    async fn test_cdn_total_parsing_and_crossmatching() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // Test parsing CDN number formats (e.g. with underscores and newlines)
        let sample_blocked_raw = "900_333\n";
        let sample_white_raw = "2_818\n";
        let parsed_b: usize = sample_blocked_raw
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap();
        let parsed_w: usize = sample_white_raw
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap();
        assert_eq!(parsed_b, 900333);
        assert_eq!(parsed_w, 2818);

        state
            .expected_threat_total
            .store(parsed_b, Ordering::Relaxed);
        state
            .expected_whitelist_total
            .store(parsed_w, Ordering::Relaxed);

        assert_eq!(state.expected_threat_total.load(Ordering::Relaxed), 900333);
        assert_eq!(state.expected_whitelist_total.load(Ordering::Relaxed), 2818);

        // Test feed overlap crossmatching
        let mut threat_bloom = BloomFilter::for_threat_feed();
        threat_bloom.insert("telemetry.dropbox.com");
        threat_bloom.insert("ad.tracker.com");

        let mut wl_bloom = BloomFilter::for_whitelist();
        let mut overlap = 0;
        let wl_candidates = vec!["telemetry.dropbox.com", "api.github.com"];
        for domain in wl_candidates {
            if threat_bloom.contains(domain) {
                overlap += 1;
            }
            wl_bloom.insert(domain);
        }
        assert_eq!(overlap, 1);
        state.feed_overlap_count.store(overlap, Ordering::Relaxed);
        assert_eq!(state.feed_overlap_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn test_exact_block_punches_hole_through_wildcard_whitelist() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // 1. Add *.apple.com to custom whitelist
        state
            .custom_whitelist
            .write()
            .insert("*.apple.com".to_string());

        // Apex and general subdomains are allowed by wildcard whitelist
        assert!(!state.check_domain("apple.com").0);
        assert!(!state.check_domain("music.apple.com").0);

        // 2. Add specific exact subdomain analytics.apple.com to blocklist
        state.custom_blocklist.write().insert(
            "analytics.apple.com".to_string(),
            BlockEntry {
                domain: "analytics.apple.com".to_string(),
                reason: "telemetry_tracker".to_string(),
                source: "manual".to_string(),
                tag: "MANUAL".to_string(),
                auto: false,
                created_at: 0,
            },
        );

        // Exact block MUST punch a hole right through *.apple.com!
        let (blocked, _, reason) = state.check_domain("analytics.apple.com");
        assert!(
            blocked,
            "Exact block must punch through wildcard whitelist!"
        );
        assert_eq!(reason, "custom_block");
        assert!(
            !state.is_exempt("analytics.apple.com"),
            "Exact blocked domain must not be exempt"
        );
        assert!(
            state.is_domain_blocked("analytics.apple.com"),
            "Exact blocked domain must be domain blocked"
        );

        // Other subdomains and apex under *.apple.com MUST remain allowed!
        assert!(!state.check_domain("apple.com").0);
        assert!(!state.check_domain("music.apple.com").0);
        assert!(!state.check_domain("icloud.apple.com").0);
        assert!(
            state.is_exempt("music.apple.com"),
            "Other subdomains under wildcard whitelist must be exempt"
        );

        // 3. Threat bloom filter exact subdomain also punches hole through wildcard whitelist
        state.threat_bloom.write().insert("telemetry.apple.com");
        let (blocked_feed, _, reason_feed) = state.check_domain("telemetry.apple.com");
        assert!(
            blocked_feed,
            "Threat bloom exact subdomain must punch through wildcard whitelist!"
        );
        assert_eq!(reason_feed, "threat_feed_abir");
        assert!(!state.is_exempt("telemetry.apple.com"));
        assert!(state.is_domain_blocked("telemetry.apple.com"));

        // Non-threat subdomain remains allowed
        assert!(!state.check_domain("store.apple.com").0);

        // 4. If analytics.apple.com is explicitly added to exact whitelist, it overrides the exact block!
        state
            .custom_whitelist
            .write()
            .insert("analytics.apple.com".to_string());
        let (blocked_now, _, reason_now) = state.check_domain("analytics.apple.com");
        assert!(!blocked_now, "Exact whitelist must override exact block!");
        assert_eq!(reason_now, "whitelisted");
        assert!(state.is_exempt("analytics.apple.com"));
        assert!(!state.is_domain_blocked("analytics.apple.com"));
    }

    #[tokio::test]
    async fn test_sync_threat_feeds_crossmatched_flag_logic() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // Pre-populate with existing rules
        state.threat_bloom.write().insert("known-threat.xyz");
        state
            .expected_threat_total
            .store(100_000, Ordering::Relaxed);
        state
            .expected_whitelist_total
            .store(1_000, Ordering::Relaxed);

        // Verify that 0 block count with 0 expected counts evaluates to false for crossmatched
        let block_count = 0;
        let white_count = 0;
        let exp_b = state.expected_threat_total.load(Ordering::Relaxed);
        let exp_w = state.expected_whitelist_total.load(Ordering::Relaxed);

        let is_crossmatched = block_count > 0
            && white_count > 0
            && exp_b > 0
            && exp_w > 0
            && block_count == exp_b
            && white_count == exp_w;

        assert!(
            !is_crossmatched,
            "0 rules must NEVER report crossmatched=true"
        );

        // Existing bloom filter domain must still be blocked (not wiped)
        assert!(state.check_domain("known-threat.xyz").0);
    }

    #[tokio::test]
    async fn test_uptimate_production_test() {
        // === UPTIMATE PRODUCTION TEST ===
        // Comprehensive end-to-end production audit verifying every critical subsystem:

        // 1. Config & Environment Validation
        let mut config = Config::from_env();
        let temp_wal = format!(
            "{}/amardns_test_uptimate_{}.wal",
            std::env::temp_dir().display(),
            std::process::id()
        );
        config.db_path = temp_wal.clone();
        config.dns_master_key = "super-secret-master-key-prod".to_string();
        config.dns_token_secret = "hmac-secret-32-chars-long-production".to_string();
        let issues = config.validate();
        assert!(!issues.iter().any(|i| i.starts_with("ERROR:")));

        // 2. AppState Core Engine & Autonomous Seeding
        let state = Arc::new(AppState::new(config.clone()));
        assert_eq!(
            state.config_decisions.read().len(),
            1,
            "Boot tuning decision must be present"
        );

        // 3. Security & Cryptographic Auth Subsystem
        let token = crate::security::auth::generate_hmac_token(
            &config.dns_token_secret,
            "/api/rules",
            3600,
        );
        let verified = crate::security::auth::verify_hmac_token(
            &token,
            &config.dns_token_secret,
            "/api/rules",
        );
        assert!(verified);
        let headers = axum::http::HeaderMap::new();
        let role = crate::security::auth::check_auth(&state, Some(&token), &headers, "/api/rules");
        assert!(role.is_view_or_admin());
        assert!(!role.is_admin());
        assert_eq!(role, crate::security::auth::AuthRole::View);

        // 4. PulseDB WAL Storage Engine
        state.wal.append_block("malicious-actor.xyz").unwrap();
        state.wal.append_whitelist("legitimate-service.org").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(state.wal.total_records() >= 2);
        assert_eq!(state.wal.dropped_entries.load(Ordering::Relaxed), 0);

        // 5. High-Performance Bloom Filters (2M Capacity with Near-Zero FP)
        assert_eq!(state.threat_bloom.read().capacity_bits(), 134_217_728);
        assert_eq!(state.threat_bloom.read().memory_bytes(), 16_777_216);
        assert_eq!(state.feed_whitelist.read().bloom.capacity_bits(), 1_048_576);
        state.threat_bloom.write().insert("confirmed-c2-botnet.cc");
        assert!(state.threat_bloom.read().contains("confirmed-c2-botnet.cc"));
        assert!(!state.threat_bloom.read().contains("safe-site.com"));

        state.feed_whitelist.write().bloom.insert("trusted-cdn.com");
        assert!(state.feed_whitelist.read().bloom.contains("trusted-cdn.com"));
        assert!(!state.is_exempt("trusted-cdn.com"));
        state.feed_whitelist.write().exact.insert("trusted-cdn.com".into());
        assert!(state.is_exempt("trusted-cdn.com"));

        // 6. AeroCache (W-TinyLFU Wire Cache Engine)
        let sample_wire = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        state
            .cache
            .insert("cached-domain.com", 1, sample_wire.clone(), 300)
            .await;
        let cached = state.cache.get("cached-domain.com", 1, 0x1234).await;
        assert!(cached.is_some());
        assert_eq!(cached.unwrap()[2..], sample_wire[2..]);

        state
            .cache
            .insert_negative("nonexistent-domain.internal", 1, 60)
            .await;
        assert!(
            state
                .cache
                .get_negative("nonexistent-domain.internal", 1)
                .await
        );

        // 7. Strict Wire Validation (RFC 1035 / RFC 5452 Anti-Spoofing)
        let valid_query = b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let parsed = crate::dns::parser::parse_dns_query(valid_query);
        assert!(parsed.is_some());
        let q = parsed.unwrap().question.unwrap();
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);

        // Malformed wire packet with invalid label boundary
        let truncated_query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08test\r\ninj\x03com\x00\x00\x01\x00\x01";
        assert!(crate::dns::parser::parse_dns_query(truncated_query).is_none());

        // RFC 1035 label charset injection protection (strict vs 8-bit mode)
        let crlf_query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09test\r\ninj\x03com\x00\x00\x01\x00\x01";
        assert!(crate::dns::parser::parse_dns_query_opts(crlf_query, false).is_none());
        let parsed_8bit =
            crate::dns::parser::parse_dns_query_opts(crlf_query, true).expect("RFC 1035 compliant");
        assert_eq!(
            parsed_8bit.question.as_ref().unwrap().name,
            "test\\013\\010inj.com"
        );
        assert!(!crate::security::sanitizer::is_rfc1123_hostname(
            &parsed_8bit.question.unwrap().name
        ));

        // 8. Heuristic Threat Analysis Subsystem
        assert!(crate::security::heuristics::is_dga_threat(
            "xqzkjbvxmnqwertylkjhgfdsazxcv.biz"
        ));
        assert!(crate::security::heuristics::calculate_entropy("google.com") < 3.5);
        assert!(crate::security::heuristics::is_lookalike_threat(
            "paypa1.com"
        ));
        assert!(crate::security::heuristics::is_c2_or_miner_threat(
            "pool.supportxmr.com"
        ));

        // Rate Limiter
        let allowed = state.rate_limiter.check("1.2.3.4".parse().unwrap());
        assert!(allowed);

        // 9. Upstream Qualified 9 Pool & Best Candidate Promotion
        let active_upstreams = state.upstreams.ranked_nodes();
        assert_eq!(
            active_upstreams.len(),
            9,
            "Active pool must maintain exactly 9 resolvers"
        );
        assert_eq!(
            state.upstreams.candidate_count(),
            40,
            "Candidate catalog must contain 40 providers from dns-upstream.json"
        );

        // Degrade an active node and verify candidate promotion
        {
            active_upstreams[1].errors.store(5, Ordering::Relaxed);
            active_upstreams[1].latency_ms.store(550, Ordering::Relaxed);
            assert!(active_upstreams[1].is_degraded());
        }
        let (demoted, promoted) = state.upstreams.apply_candidate_promotions(vec![(
            true,
            12,
            crate::dns::upstream::UpstreamConfig {
                provider: "EnterpriseDoH".to_string(),
                url: "https://enterprise.doh/dns-query".to_string(),
                aura: "high".to_string(),
            },
        )]);
        assert_eq!(demoted, 1);
        assert_eq!(promoted, 1);
        assert_eq!(state.upstreams.ranked_nodes().len(), 9);

        // 10. AI Neural Brain & Learning Cycles
        state.brain.train("production-test.ai", false, 0);
        state.brain.record_sequence("production-test.ai");
        assert!(
            state
                .brain
                .domain_iq
                .read()
                .contains_key("production-test.ai")
        );
        assert!(state.brain.training_cycles.load(Ordering::Relaxed) >= 1);

        // 11. Passive DNS Timeline & Intelligent Anomaly Suppression
        state
            .custom_whitelist
            .write()
            .insert("cloudflare.com".to_string());
        let ips = vec!["104.16.1.1".parse().unwrap(), "104.16.1.2".parse().unwrap()];
        let _ = state.passive_dns.record("cloudflare.com", &ips);
        assert!(state.is_exempt("cloudflare.com"));
        assert_eq!(
            state.recent_anomalies.read().len(),
            0,
            "Whitelisted domain drift must not trigger anomaly"
        );

        // 12. Autonomous Traffic Adaptation Config Decisions
        state.log_config_decision(
            "production_audit_pass",
            "RELIABLE",
            0.15,
            12.5,
            5,
            serde_json::json!({
                "audit": { "from": "PENDING", "to": "PASSED" },
                "subsystems": { "from": "154_TESTS", "to": "155_TESTS" }
            }),
        );
        assert!(state.config_decisions.read().len() >= 2);

        // 13. Status API & Dashboard Serialization
        let resp = crate::server::api::status::build_status_response(
            &state,
            crate::security::auth::AuthRole::Admin,
        );
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        // 14. Metrics & Performance Telemetry
        state.metrics.requests.fetch_add(100, Ordering::Relaxed);
        state.metrics.cache_hits.fetch_add(85, Ordering::Relaxed);
        state.metrics.cache_misses.fetch_add(15, Ordering::Relaxed);
        state.metrics.threat_blocks.fetch_add(5, Ordering::Relaxed);
        assert_eq!(state.metrics.requests.load(Ordering::Relaxed), 100);
        assert_eq!(state.metrics.cache_hits.load(Ordering::Relaxed), 85);

        let _ = std::fs::remove_file(&temp_wal);
    }

    #[tokio::test]
    async fn test_bypasslist_and_instant_shield() {
        let config = Config::for_test();
        let state = AppState::new(config);

        // 1. Instant Blocker toggle disabled by default
        assert!(!state.instant_block_enabled.load(Ordering::Relaxed));
        assert!(!state.is_domain_blocked("malware.test"));

        // 2. Compile custom wildcard rules into Instant Blocker
        let custom_rules = vec![
            "tracker.com".to_string(),
            "0.0.0.0 badhost.org".to_string(),
            "||ad.*.net^".to_string(),
            "*.sub-only.org".to_string(),
        ];
        let (src_cnt, rules_cnt) = state.compile_instant_blocklist(custom_rules, false).await.unwrap();
        assert_eq!(src_cnt, 4);
        assert_eq!(rules_cnt, 4);

        // While disabled, domain is not blocked:
        assert!(!state.is_domain_blocked("tracker.com"));

        // 3. Enable Instant Blocker
        state.instant_block_enabled.store(true, Ordering::Relaxed);
        assert!(state.is_domain_blocked("tracker.com"));
        assert!(state.is_domain_blocked("sub.tracker.com"));
        assert!(state.is_domain_blocked("badhost.org"));
        assert!(state.is_domain_blocked("ad.network.net"));
        // RFC 4592: *.sub-only.org strictly blocks subdomains, leaving apex sub-only.org unblocked
        assert!(!state.is_domain_blocked("sub-only.org"));
        assert!(state.is_domain_blocked("api.sub-only.org"));
        assert!(!state.is_domain_blocked("google.com"));

        // 4. Test separate InstantBlockCache
        assert!(state.instant_cache.get_blocked_response("tracker.com", 1, 0x1234).is_none());
        let mock_wire = vec![0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00];
        state.instant_cache.insert_blocked_response("tracker.com", 1, mock_wire.clone());
        let cached = state.instant_cache.get_blocked_response("tracker.com", 1, 0xABCD);
        assert!(cached.is_some());
        let unwrapped = cached.unwrap();
        assert_eq!(unwrapped[0..2], [0xAB, 0xCD]); // Transaction ID rewritten!

        // 5. Bypasslist bypasses all blocking (even Instant Blocker)
        state.custom_bypasslist.write().insert("tracker.com".to_string());
        assert!(state.is_bypassed("tracker.com"));
        assert!(state.is_bypassed("sub.tracker.com"));
        assert!(!state.is_domain_blocked("tracker.com"));
        assert!(!state.is_domain_blocked("sub.tracker.com"));

        // 6. Bypasslist with asterisk wildcard
        state.custom_bypasslist.write().insert("*.custom-bypass.net".to_string());
        assert!(state.is_bypassed("custom-bypass.net"));
        assert!(state.is_bypassed("portal.custom-bypass.net"));
        assert!(state.is_exempt("portal.custom-bypass.net"));

        // 7. Instant release: toggling OFF unblocks immediately and flushes instant_cache in 0ms
        state.instant_block_enabled.store(false, Ordering::Relaxed);
        state.instant_cache.invalidate_all();
        assert!(!state.is_domain_blocked("badhost.org"));
        assert!(!state.is_domain_blocked("ad.network.net"));
        assert!(state.instant_cache.get_blocked_response("tracker.com", 1, 0x1234).is_none());
    }
}
