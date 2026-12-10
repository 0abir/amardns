use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES_PER_DOMAIN: usize = 50;
const MAX_AGE_SECS: u64 = 7 * 24 * 3600; // 7 days
const MAX_TRACKED_DOMAINS: usize = 10_000; // Cap to prevent memory leaks in passive DNS store

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PassiveDnsEntry {
    pub ip: String,
    pub seen_at: u64,
}

#[derive(Default)]
struct DomainRecord {
    entries: VecDeque<PassiveDnsEntry>,
    last_ips: [Vec<IpAddr>; 2],
    last_drift: Option<(u64, String, String)>,
}

pub struct PassiveDnsStore {
    inner: RwLock<HashMap<String, DomainRecord>>,
    pub drift_events: AtomicU64,
    pub total_observations: AtomicU64,
}

impl PassiveDnsStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            drift_events: AtomicU64::new(0),
            total_observations: AtomicU64::new(0),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Records IPs observed for a domain. Returns Some(old_ips) if IP set changed (drift detected).
    pub fn record(&self, domain: &str, ips: &[IpAddr]) -> Option<Vec<String>> {
        if ips.is_empty() {
            return None;
        }
        let now = Self::now_secs();
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut families = [Vec::new(), Vec::new()];
        for ip in ips {
            let family = &mut families[usize::from(ip.is_ipv6())];
            if family.len() < MAX_ENTRIES_PER_DOMAIN && !family.contains(ip) {
                family.push(*ip);
            }
        }

        let mut map = self.inner.write();
        if map.len() >= MAX_TRACKED_DOMAINS && !map.contains_key(&clean) {
            if let Some(oldest_key) = map.keys().next().cloned() {
                map.remove(&oldest_key);
            }
        }
        let rec = map.entry(clean).or_default();

        // Evict stale entries
        let cutoff = now.saturating_sub(MAX_AGE_SECS);
        while rec
            .entries
            .front()
            .map(|e| e.seen_at < cutoff)
            .unwrap_or(false)
        {
            rec.entries.pop_front();
        }

        if rec.entries.is_empty() {
            rec.last_ips = Default::default();
        }
        let mut drift_old = Vec::new();
        for (old, mut new) in rec.last_ips.iter_mut().zip(families) {
            if new.is_empty() {
                continue;
            }
            new.sort_unstable();
            if !old.is_empty() && *old != new {
                let before = old.iter().map(ToString::to_string).collect::<Vec<_>>();
                let after = new.iter().map(ToString::to_string).collect::<Vec<_>>();
                rec.last_drift = Some((now, before.join(", "), after.join(", ")));
                drift_old.extend(before);
            }
            for ip in &new {
                if rec.entries.len() >= MAX_ENTRIES_PER_DOMAIN {
                    rec.entries.pop_front();
                }
                rec.entries.push_back(PassiveDnsEntry {
                    ip: ip.to_string(),
                    seen_at: now,
                });
            }
            *old = new;
        }
        if !drift_old.is_empty() {
            self.drift_events.fetch_add(1, Ordering::Relaxed);
        }
        self.total_observations.fetch_add(1, Ordering::Relaxed);

        (!drift_old.is_empty()).then_some(drift_old)
    }

    /// Returns the timeline (most recent first) for a domain.
    pub fn get_timeline(&self, domain: &str) -> Vec<PassiveDnsEntry> {
        let clean = domain.trim_end_matches('.').to_ascii_lowercase();
        let map = self.inner.read();
        if let Some(rec) = map.get(&clean) {
            let mut entries: Vec<PassiveDnsEntry> = rec.entries.iter().cloned().collect();
            entries.reverse();
            entries
        } else {
            Vec::new()
        }
    }

    /// Returns the total number of tracked domains.
    pub fn domain_count(&self) -> usize {
        self.inner.read().len()
    }

    /// Returns recent drift events (IP changes) across all domains.
    pub fn get_recent_drifts(&self, limit: usize) -> Vec<serde_json::Value> {
        let now = Self::now_secs();
        let map = self.inner.read();
        let cutoff = now.saturating_sub(3600);
        let mut events: Vec<_> = map
            .iter()
            .filter_map(|(domain, record)| {
                let (time, old, new) = record.last_drift.as_ref()?;
                (*time >= cutoff).then_some((*time, domain, old, new))
            })
            .collect();
        events.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        events.into_iter().take(limit).map(|(time, domain, old, new)| {
            serde_json::json!({"domain": domain, "newIp": new, "oldIp": old, "seenAt": time})
        }).collect()
    }

    /// Prunes expired timeline entries from all tracked domains and drops empty domain records.
    pub fn prune_idle(&self) {
        let now = Self::now_secs();
        let cutoff = now.saturating_sub(MAX_AGE_SECS);
        let mut map = self.inner.write();
        map.retain(|_, rec| {
            while rec
                .entries
                .front()
                .map(|e| e.seen_at < cutoff)
                .unwrap_or(false)
            {
                rec.entries.pop_front();
            }
            !rec.entries.is_empty()
        });
    }
}

impl Default for PassiveDnsStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_compares_distinct_records_of_the_same_family() {
        let store = PassiveDnsStore::new();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        let v6 = "2001:db8::1".parse().unwrap();
        for ips in [&[a, b][..], &[v6], &[b, a, a]] {
            assert!(store.record("host.test", ips).is_none());
        }
        assert!(store.get_recent_drifts(1).is_empty());
        assert!(store.record("host.test", &[b]).is_some());
        assert_eq!(store.get_recent_drifts(1)[0]["newIp"], "192.0.2.2");
    }
}
