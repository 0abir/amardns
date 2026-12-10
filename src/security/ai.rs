use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

const INITIAL_WEIGHTS: [f32; 8] = [0.10, 0.25, -0.50, 0.35, 0.30, 0.35, 0.40, -0.60];
const DOMAIN_LIMIT: usize = 3_000;
const TRANSITION_LIMIT: usize = 500;
const CHILD_LIMIT: usize = 8;
const SEQUENCE_LIMIT: usize = 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BrainBackup {
    neural_weights: Option<[f32; 8]>,
    #[serde(
        default,
        rename = "domainIQ",
        deserialize_with = "bounded_optional_map::<_, _, DOMAIN_LIMIT>"
    )]
    domain_iq: Option<HashMap<String, DomainSample>>,
    #[serde(
        default,
        deserialize_with = "bounded_optional_map::<_, _, DOMAIN_LIMIT>"
    )]
    markov: Option<HashMap<String, u32>>,
    #[serde(
        default,
        deserialize_with = "bounded_optional_map::<_, _, TRANSITION_LIMIT>"
    )]
    domain_transitions: Option<HashMap<String, ChildCounts>>,
    training_cycles: Option<u64>,
    decisions_made: Option<u64>,
}

#[derive(Deserialize)]
struct ChildCounts(
    #[serde(deserialize_with = "bounded_map::<_, _, CHILD_LIMIT>")] HashMap<String, u32>,
);

fn bounded_map<'de, D, V, const LIMIT: usize>(
    deserializer: D,
) -> Result<HashMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Visitor<V, const LIMIT: usize>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>, const LIMIT: usize> serde::de::Visitor<'de> for Visitor<V, LIMIT> {
        type Value = HashMap<String, V>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "a model map of up to {LIMIT} entries")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut access: A,
        ) -> Result<Self::Value, A::Error> {
            let mut map = HashMap::new();
            while let Some(key) = access.next_key::<String>()? {
                if map.len() >= LIMIT || key.len() > 1020 || map.contains_key(&key) {
                    return Err(serde::de::Error::custom(
                        "duplicate or oversized model input",
                    ));
                }
                map.insert(key, access.next_value()?);
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(Visitor::<V, LIMIT>(std::marker::PhantomData))
}

fn bounded_optional_map<'de, D, V, const LIMIT: usize>(
    deserializer: D,
) -> Result<Option<HashMap<String, V>>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    bounded_map::<D, V, LIMIT>(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainSample {
    queries: u64,
    threat_score: f32,
    entropy: Option<f32>,
    safe: Option<u32>,
    last_seen: u64,
}

fn valid_weights(weights: &[f32; 8]) -> bool {
    weights.iter().all(|value| (-3.0..=3.0).contains(value))
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1020
        && !name.chars().any(char::is_control)
        && crate::security::sanitizer::is_rfc1035_dns_name(name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainKnowledge {
    pub domain: String,
    #[serde(rename = "queryCount")]
    pub query_count: u64,
    #[serde(rename = "threatScore")]
    pub threat_score: f32,
    pub entropy: f32,
    #[serde(rename = "safeResolutions")]
    pub safe_resolutions: u32,
    #[serde(rename = "lastSeen")]
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AIDecisionRecord {
    pub id: u64,
    pub timestamp: u64,
    pub domain: String,
    pub entropy: f32,
    #[serde(rename = "threatScore")]
    pub threat_score: f32,
    pub features: [f32; 8],
    pub action: String,
    pub reason: String,
    #[serde(rename = "utilityProof")]
    pub utility_proof: String,
}

/// Dynamic Online Neural Network & Markov Learning Brain for AmarDNS.
/// Gains real domain intelligence from live traffic, stores trained weights and Markov models,
/// and provides inferences for DGA and domain anomaly detection.
pub struct AIBrain {
    pub domain_iq: RwLock<HashMap<String, DomainKnowledge>>,
    pub markov_model: RwLock<HashMap<String, u32>>,
    pub neural_weights: RwLock<[f32; 8]>,
    pub domain_transitions: RwLock<HashMap<String, HashMap<String, u32>>>,
    last_query_sequence:
        parking_lot::Mutex<HashMap<std::net::IpAddr, (String, std::time::Instant)>>,
    pub prefetch_triggers: AtomicU64,
    #[allow(dead_code)]
    pub prefetch_hits: AtomicU64,
    pub training_cycles: AtomicU64,
    pub decisions_made: AtomicU64,
    pub recent_decisions: RwLock<VecDeque<AIDecisionRecord>>,
    pub zero_day_blocks: AtomicU64,
    pub typo_blocks: AtomicU64,
    pub fp_suppressions: AtomicU64,
    pub last_sync_time: AtomicU64,
}

impl AIBrain {
    pub fn new() -> Self {
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            domain_iq: RwLock::new(HashMap::new()),
            markov_model: RwLock::new(HashMap::new()),
            neural_weights: RwLock::new(INITIAL_WEIGHTS),
            domain_transitions: RwLock::new(HashMap::new()),
            last_query_sequence: parking_lot::Mutex::new(HashMap::new()),
            prefetch_triggers: AtomicU64::new(0),
            prefetch_hits: AtomicU64::new(0),
            training_cycles: AtomicU64::new(0),
            decisions_made: AtomicU64::new(0),
            recent_decisions: RwLock::new(VecDeque::new()),
            zero_day_blocks: AtomicU64::new(0),
            typo_blocks: AtomicU64::new(0),
            fp_suppressions: AtomicU64::new(0),
            last_sync_time: AtomicU64::new(now_sec),
        }
    }

    /// Records client query sequence to learn domain correlation transitions (A -> B)
    #[cfg(test)]
    pub fn record_sequence(&self, domain: &str) {
        self.record_client_sequence(std::net::Ipv4Addr::LOCALHOST.into(), domain);
    }

    pub fn record_client_sequence(&self, client_ip: std::net::IpAddr, domain: &str) {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
        let mut last_guard = self.last_query_sequence.lock();
        if !last_guard.contains_key(&client_ip)
            && last_guard.len() >= SEQUENCE_LIMIT
            && let Some(old) = last_guard.keys().next().copied()
        {
            last_guard.remove(&old);
        }
        if let Some((prev_domain, prev_time)) = last_guard.insert(client_ip, (clean.clone(), now)) {
            drop(last_guard);
            let elapsed = now.saturating_duration_since(prev_time).as_secs_f64();
            // If consecutive queries arrive within 2.5s and domains differ, record correlation
            if elapsed <= 2.5 && prev_domain != clean {
                let mut transitions = self.domain_transitions.write();
                if transitions.len() >= TRANSITION_LIMIT && !transitions.contains_key(&prev_domain)
                {
                    if let Some(k) = transitions.keys().next().cloned() {
                        transitions.remove(&k);
                    }
                }
                let child_map = transitions.entry(prev_domain).or_default();
                if child_map.len() < CHILD_LIMIT || child_map.contains_key(&clean) {
                    let counter = child_map.entry(clean.clone()).or_insert(0);
                    *counter = counter.saturating_add(1);
                }
            }
        }
    }

    /// Retrieves high-confidence predicted subresources for proactive prefetching
    pub fn get_prefetch_candidates(&self, domain: &str) -> Vec<String> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let transitions = self.domain_transitions.read();
        if let Some(children) = transitions.get(&clean) {
            let mut candidates: Vec<(&String, &u32)> =
                children.iter().filter(|&(_, &count)| count >= 2).collect();
            candidates.sort_by(|a, b| b.1.cmp(a.1));
            candidates
                .into_iter()
                .take(2)
                .map(|(d, _)| d.clone())
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Trains the brain online on an observed domain and resolution outcome.
    pub fn train(&self, domain: &str, is_threat: bool, rcode: u16) {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || clean.len() < 3 {
            return;
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        // 1. Update Markov character-transition model (bigrams)
        // Cap at 3000 bigrams — fast O(1) FIFO eviction via HashMap::drain
        let bytes = clean.as_bytes();
        {
            let mut markov = self.markov_model.write();
            for w in bytes.windows(2) {
                if let Ok(s) = std::str::from_utf8(w) {
                    if markov.len() < DOMAIN_LIMIT || markov.contains_key(s) {
                        let count = markov.entry(s.to_string()).or_default();
                        *count = count.saturating_add(1);
                    }
                }
            }
        }

        // 2. Compute features for domain
        let (features, entropy) = self.extract_features(&clean);

        // 3. Online neural learning: Stochastic gradient update
        {
            let mut weights = self.neural_weights.write();
            let lr = 0.01f32;
            let target = if is_threat { 1.0f32 } else { 0.0f32 };
            let raw_pred: f32 = weights
                .iter()
                .zip(features.iter())
                .map(|(w, f)| w * f)
                .sum();
            let pred = 1.0 / (1.0 + (-raw_pred).exp());
            let error = target - pred;

            for i in 0..8 {
                weights[i] = (weights[i] + lr * error * features[i]).clamp(-3.0, 3.0);
            }
        }

        // 4. Update Domain IQ repository
        // Cap at 3000 domains. O(1) eviction: grab any key (HashMap iteration order is pseudo-random
        // due to RandomState hasher), so we naturally evict a random entry without O(n) min scan.
        {
            let mut iq = self.domain_iq.write();
            if iq.len() >= DOMAIN_LIMIT && !iq.contains_key(&clean) {
                if let Some(old_key) = iq.keys().next().cloned() {
                    iq.remove(&old_key);
                }
            }
            let entry = iq.entry(clean.clone()).or_insert_with(|| DomainKnowledge {
                domain: clean,
                query_count: 0,
                threat_score: if is_threat { 0.95 } else { 0.05 },
                entropy,
                safe_resolutions: 0,
                last_seen: now,
            });
            entry.query_count = entry.query_count.saturating_add(1);
            entry.last_seen = now;
            if is_threat {
                entry.threat_score = (entry.threat_score * 0.7 + 0.3).min(1.0);
            } else if rcode == 0 {
                entry.safe_resolutions = entry.safe_resolutions.saturating_add(1);
                entry.threat_score = (entry.threat_score * 0.85).max(0.01);
            }
        }

        self.training_cycles.fetch_add(1, Ordering::Relaxed);
        self.last_sync_time.store(now, Ordering::Relaxed);
    }

    /// Evaluates a domain without incrementing the live user queries decisions counter (used for telemetry benchmarks and dry-runs).
    pub fn evaluate_internal(&self, domain: &str) -> (f32, &'static str) {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return (0.0, "clean");
        }

        let (features, _) = self.extract_features(&clean);
        let weights = self.neural_weights.read();
        let raw_pred: f32 = weights
            .iter()
            .zip(features.iter())
            .map(|(w, f)| w * f)
            .sum();
        let score = 1.0 / (1.0 + (-raw_pred).exp());

        let verdict = if score > 0.80 {
            "ai_neural_threat"
        } else if score > 0.60 {
            "ai_elevated_risk"
        } else {
            "benign"
        };

        (score, verdict)
    }

    /// Evaluates a live query and increments the decision counter.
    pub fn evaluate(&self, domain: &str) -> (f32, &'static str) {
        self.decisions_made.fetch_add(1, Ordering::Relaxed);
        self.evaluate_internal(domain)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_decision(
        &self,
        domain: &str,
        entropy: f32,
        threat_score: f32,
        features: [f32; 8],
        action: &str,
        reason: &str,
        utility_proof: &str,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let mut guard = self.recent_decisions.write();
        let id = guard.back().map(|d| d.id + 1).unwrap_or(1);
        guard.push_back(AIDecisionRecord {
            id,
            timestamp: now,
            domain: domain.to_string(),
            entropy,
            threat_score,
            features,
            action: action.to_string(),
            reason: reason.to_string(),
            utility_proof: utility_proof.to_string(),
        });
        while guard.len() > 150 {
            guard.pop_front();
        }
    }

    pub fn get_recent_decisions(&self, limit: usize) -> Vec<AIDecisionRecord> {
        let guard = self.recent_decisions.read();
        let take_n = limit.min(guard.len());
        guard.iter().rev().take(take_n).cloned().collect()
    }

    /// Calculates domain feature vector for neural network and Markov scoring.
    pub fn extract_features(&self, domain: &str) -> ([f32; 8], f32) {
        let len = domain.len() as f32;
        let mut char_counts = [0usize; 256];
        let mut vowels = 0usize;
        let mut digits = 0usize;
        let mut max_cons = 0usize;
        let mut curr_cons = 0usize;

        for &b in domain.as_bytes() {
            char_counts[b as usize] += 1;
            if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u') {
                vowels += 1;
                curr_cons = 0;
            } else if b.is_ascii_alphabetic() {
                curr_cons += 1;
                max_cons = max_cons.max(curr_cons);
            } else if b.is_ascii_digit() {
                digits += 1;
                curr_cons = 0;
            } else {
                curr_cons = 0;
            }
        }

        // Shannon entropy
        let mut entropy = 0.0f32;
        for &c in &char_counts {
            if c > 0 {
                let p = c as f32 / len;
                entropy -= p * p.log2();
            }
        }

        // Markov anomaly: check how many bigrams are unknown or rare
        let markov = self.markov_model.read();
        let mut unknown_bigrams = 0usize;
        let bytes = domain.as_bytes();
        let total_bigrams = bytes.len().saturating_sub(1).max(1);
        for w in bytes.windows(2) {
            if let Ok(s) = std::str::from_utf8(w) {
                if markov.get(s).copied().unwrap_or(0) == 0 {
                    unknown_bigrams += 1;
                }
            }
        }
        drop(markov);
        let markov_anomaly = unknown_bigrams as f32 / total_bigrams as f32;

        let f0 = (len / 32.0).min(1.5);
        let f1 = (entropy / 4.0).min(1.5);
        let f2 = (vowels as f32 / len.max(1.0)).min(1.0);
        let f3 = (digits as f32 / len.max(1.0)).min(1.0);
        let f4 = (max_cons as f32 / 8.0).min(1.5);
        let f5 = markov_anomaly;
        let f6 =
            if domain.contains("paypal") || domain.contains("google") || domain.contains("apple") {
                0.8
            } else {
                0.0
            };
        let f7 = {
            let iq = self.domain_iq.read();
            if let Some(entry) = iq.get(domain) {
                if entry.safe_resolutions > 0 && entry.threat_score < 0.2 {
                    1.0f32
                } else if entry.threat_score > 0.8 {
                    -1.0f32
                } else {
                    0.0f32
                }
            } else {
                0.0f32
            }
        };

        ([f0, f1, f2, f3, f4, f5, f6, f7], entropy)
    }

    /// Exports a bounded snapshot of the trained model.
    pub fn export_json(&self) -> serde_json::Value {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let iq_guard = self.domain_iq.read();
        let markov_guard = self.markov_model.read();
        let weights_guard = self.neural_weights.read();

        // Convert domain IQ to json map
        let mut domain_iq_json = serde_json::Map::new();
        for (k, v) in iq_guard.iter() {
            domain_iq_json.insert(
                k.clone(),
                serde_json::json!({
                    "queries": v.query_count,
                    "threatScore": v.threat_score,
                    "entropy": v.entropy,
                    "safe": v.safe_resolutions,
                    "lastSeen": v.last_seen
                }),
            );
        }

        let transitions = self.domain_transitions.read();
        serde_json::json!({
            "version": "1.0.0",
            "engine": "AmarDNS Perpetual AI Brain",
            "trainedAt": now,
            "trainingCycles": self.training_cycles.load(Ordering::Relaxed),
            "decisionsMade": self.decisions_made.load(Ordering::Relaxed),
            "neuralWeights": *weights_guard,
            "domainIQ": domain_iq_json,
            "markov": &*markov_guard,
            "domainTransitions": &*transitions,
            "summary": {
                "domainsLearned": iq_guard.len(),
                "bigramsLearned": markov_guard.len(),
                "neuralParams": weights_guard.len(),
                "transitionsLearned": transitions.len()
            }
        })
    }

    /// Imports trained brain knowledge from backup, updating neural weights, Domain IQ, and Markov models.
    pub fn import_json(&self, data: &serde_json::Value) -> Result<usize, String> {
        // Parse and validate every supplied section before publishing any of them.
        let backup =
            BrainBackup::deserialize(data).map_err(|e| format!("Invalid brain backup: {e}"))?;
        self.apply_backup(backup)
    }

    pub fn import_bytes(&self, data: &[u8]) -> Result<usize, String> {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            data: Option<std::borrow::Cow<'a, str>>,
        }
        let envelope: Envelope<'_> =
            serde_json::from_slice(data).map_err(|e| format!("Invalid brain backup: {e}"))?;
        let input = envelope.data.as_deref().map_or(data, str::as_bytes);
        let backup =
            serde_json::from_slice(input).map_err(|e| format!("Invalid brain backup: {e}"))?;
        self.apply_backup(backup)
    }

    fn apply_backup(&self, backup: BrainBackup) -> Result<usize, String> {
        if backup.domain_iq.is_none()
            && backup.markov.is_none()
            && backup.neural_weights.is_none()
            && backup.domain_transitions.is_none()
            && backup.training_cycles.is_none()
            && backup.decisions_made.is_none()
        {
            return Err("Backup contains no recognized model data".into());
        }
        if backup
            .neural_weights
            .as_ref()
            .is_some_and(|w| !valid_weights(w))
        {
            return Err("Neural weights exceed the trained range".into());
        }
        if let Some(iq) = &backup.domain_iq
            && (iq.len() > DOMAIN_LIMIT
                || iq.iter().any(|(name, v)| {
                    !valid_domain(name)
                        || !(0.0..=1.0).contains(&v.threat_score)
                        || v.entropy.is_some_and(|e| !(0.0..=8.0).contains(&e))
                }))
        {
            return Err("Invalid or oversized Domain IQ data".into());
        }
        if let Some(markov) = &backup.markov
            && (markov.len() > DOMAIN_LIMIT
                || markov
                    .keys()
                    .any(|key| key.len() != 2 || key.chars().any(char::is_control)))
        {
            return Err("Invalid or oversized Markov data".into());
        }
        if let Some(transitions) = &backup.domain_transitions
            && (transitions.len() > TRANSITION_LIMIT
                || transitions.iter().any(|(parent, children)| {
                    !valid_domain(parent) || children.0.keys().any(|child| !valid_domain(child))
                }))
        {
            return Err("Invalid or oversized domain transitions".into());
        }

        let loaded = backup.domain_iq.as_ref().map_or(0, HashMap::len);
        if let Some(iq) = backup.domain_iq {
            *self.domain_iq.write() = iq
                .into_iter()
                .map(|(domain, sample)| {
                    (
                        domain.clone(),
                        DomainKnowledge {
                            domain,
                            query_count: sample.queries,
                            threat_score: sample.threat_score,
                            entropy: sample.entropy.unwrap_or(2.5),
                            safe_resolutions: sample.safe.unwrap_or(0),
                            last_seen: sample.last_seen,
                        },
                    )
                })
                .collect();
        }
        if let Some(markov) = backup.markov {
            *self.markov_model.write() = markov;
        }
        if let Some(transitions) = backup.domain_transitions {
            *self.domain_transitions.write() = transitions
                .into_iter()
                .map(|(parent, children)| (parent, children.0))
                .collect();
        }
        if let Some(weights) = backup.neural_weights {
            *self.neural_weights.write() = weights;
        }
        if let Some(cycles) = backup.training_cycles {
            self.training_cycles.store(cycles, Ordering::Relaxed);
        }
        if let Some(decisions) = backup.decisions_made {
            self.decisions_made.store(decisions, Ordering::Relaxed);
        }
        Ok(loaded)
    }

    /// Prunes single-hit noise and stale domain data from the brain.
    pub fn prune_noise(&self) -> usize {
        let mut iq = self.domain_iq.write();
        let before = iq.len();
        iq.retain(|_, v| v.query_count > 1);
        before - iq.len()
    }

    /// Estimates the in-memory byte size of the trained brain data.
    /// Returns near-zero after a fresh start or NUKE, and grows dynamically as domains are learned.
    pub fn memory_bytes(&self) -> usize {
        let iq_count = self.domain_iq.read().len();
        let markov_count = self.markov_model.read().len();
        // Each DomainKnowledge is ~128 bytes, each Markov bigram entry is ~16 bytes, weights 32 bytes
        let transition_bytes: usize = self
            .domain_transitions
            .read()
            .values()
            .map(|children| 64 + children.len() * 48)
            .sum();
        let sequence_count = self.last_query_sequence.lock().len();
        iq_count * 128 + markov_count * 16 + transition_bytes + sequence_count * 72 + 32
    }

    /// Clears all learned knowledge to a factory hollow state (called during NUKE).
    pub fn clear(&self) {
        self.domain_iq.write().clear();
        self.markov_model.write().clear();
        self.recent_decisions.write().clear();
        self.last_query_sequence.lock().clear();
        self.domain_transitions.write().clear();
        self.prefetch_hits.store(0, Ordering::Relaxed);
        self.prefetch_triggers.store(0, Ordering::Relaxed);
        *self.neural_weights.write() = INITIAL_WEIGHTS;
        self.training_cycles.store(0, Ordering::Relaxed);
        self.decisions_made.store(0, Ordering::Relaxed);
        self.zero_day_blocks.store(0, Ordering::Relaxed);
        self.typo_blocks.store(0, Ordering::Relaxed);
        self.fp_suppressions.store(0, Ordering::Relaxed);
    }

    /// Serialize trained weights and markov model to a JSON string for persistence.
    #[allow(dead_code)]
    pub fn export_weights(&self) -> String {
        let weights = *self.neural_weights.read();
        let markov = self.markov_model.read();
        serde_json::json!({
            "neural_weights": weights.as_ref(),
            "training_cycles": self.training_cycles.load(std::sync::atomic::Ordering::Relaxed),
            "markov_sample_count": markov.len()
        })
        .to_string()
    }

    /// Restore trained weights from a previously exported JSON string.
    /// Returns true on success, false if the JSON is invalid or weights array length mismatches.
    #[allow(dead_code)]
    pub fn import_weights(&self, json: &str) -> bool {
        #[derive(Deserialize)]
        struct Weights {
            neural_weights: [f32; 8],
        }
        if let Ok(data) = serde_json::from_str::<Weights>(json)
            && valid_weights(&data.neural_weights)
        {
            *self.neural_weights.write() = data.neural_weights;
            return true;
        }
        false
    }
}

impl Default for AIBrain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ai_brain_fresh_memory_size_and_nuke() {
        let brain = AIBrain::new();
        // Fresh brain must have minimal baseline memory, not 2846 KB!
        assert!(brain.memory_bytes() <= 64);

        brain.train("example.com", false, 0);
        brain.train("google.com", false, 0);
        assert!(brain.memory_bytes() > 64);

        brain.clear();
        assert_eq!(brain.memory_bytes(), 32);
        assert_eq!(brain.training_cycles.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_ai_brain_learning_and_decision() {
        let brain = AIBrain::new();
        brain.train("cloudflare.com", false, 0);
        brain.train("github.com", false, 0);

        let (score, verdict) = brain.evaluate("cloudflare.com");
        assert!(
            score < 0.6,
            "Clean domain should have low threat score, got {}",
            score
        );
        assert_eq!(verdict, "benign");

        // Threat training
        brain.train("x7z9123847a98q1.cc", true, 3);
        let (threat_score, _) = brain.evaluate("x7z9123847a98q1.cc");
        assert!(threat_score > 0.6);
    }

    #[test]
    fn test_ai_brain_export_import_roundtrip() {
        let brain = AIBrain::new();
        brain.train("apple.com", false, 0);
        brain.train("malware-c2.net", true, 3);

        let exported = brain.export_json();
        assert!(exported.get("customBlocklist").is_none());
        assert!(exported.get("customWhitelist").is_none());
        assert_eq!(
            exported.get("version").and_then(|v| v.as_str()),
            Some("1.0.0")
        );
        let json_str = serde_json::to_string(&exported).unwrap();
        // Exported data must NOT be 104 bytes empty stub!
        assert!(json_str.len() > 200);

        let new_brain = AIBrain::new();
        assert_eq!(new_brain.import_bytes(json_str.as_bytes()).unwrap(), 2);
        let envelope = serde_json::json!({"data": json_str}).to_string();
        assert_eq!(new_brain.import_bytes(envelope.as_bytes()).unwrap(), 2);
        let res = new_brain.import_json(&exported);
        assert!(res.is_ok());
        assert!(new_brain.domain_iq.read().len() >= 2);
        let before = new_brain.markov_model.read().clone();
        new_brain.import_json(&exported).unwrap();
        assert_eq!(before, *new_brain.markov_model.read());
        let invalid = serde_json::json!({"markov": {}, "neuralWeights": [20, 0, 0, 0, 0, 0, 0, 0]});
        assert!(new_brain.import_json(&invalid).is_err());
        assert_eq!(before, *new_brain.markov_model.read());
    }

    #[test]
    fn clients_learn_separate_sequences() {
        let brain = AIBrain::new();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        for _ in 0..3 {
            brain.record_client_sequence(a, "first.example");
            brain.record_client_sequence(b, "other.example");
            brain.record_client_sequence(a, "second.example");
        }
        assert_eq!(
            brain.get_prefetch_candidates("first.example"),
            ["second.example"]
        );
        assert!(brain.get_prefetch_candidates("other.example").is_empty());
        brain.clear();
        assert!(brain.get_prefetch_candidates("first.example").is_empty());
    }

    #[test]
    fn test_predictive_dependency_prefetch_learning() {
        let brain = AIBrain::new();

        // Sequence: user visits youtube.com, then immediately visits i.ytimg.com twice
        brain.record_sequence("youtube.com");
        brain.record_sequence("i.ytimg.com");

        // Repeat sequence to cross threshold >= 2
        brain.record_sequence("youtube.com");
        brain.record_sequence("i.ytimg.com");

        let candidates = brain.get_prefetch_candidates("youtube.com");
        assert_eq!(candidates, vec!["i.ytimg.com"]);

        // Unknown domain has no predictions
        assert!(brain.get_prefetch_candidates("unknown-site.org").is_empty());
    }
}
