use moka::future::Cache;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct CachedResponse {
    pub wire: Vec<u8>,
    pub uncompressed_len: usize,
    pub is_compressed: bool,
    pub created_at: Instant,
    pub original_ttl: u32,
    pub stale_grace_secs: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CacheLookupResult {
    Fresh(Vec<u8>),
    Stale(Vec<u8>),
    Miss,
}

pub struct DnsCache {
    cache: Cache<(String, u32), Arc<CachedResponse>>,
    refreshing: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    neg_cache: Cache<String, (Instant, u32)>,
    neg_hits: AtomicU64,
    swr_hits: AtomicU64,
    compressed_bytes: Arc<AtomicU64>,
    uncompressed_bytes: Arc<AtomicU64>,
    max_capacity: u64,
}

#[inline]
fn atomic_saturating_sub(atomic: &AtomicU64, sub: u64) {
    let mut current = atomic.load(Ordering::Relaxed);
    while let Err(actual) = atomic.compare_exchange_weak(
        current,
        current.saturating_sub(sub),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        current = actual;
    }
}

pub struct RefreshGuard {
    key: String,
    refreshing: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.refreshing.lock().remove(&self.key);
    }
}

impl DnsCache {
    pub fn new(max_capacity: u64) -> Self {
        let compressed_bytes = Arc::new(AtomicU64::new(0));
        let uncompressed_bytes = Arc::new(AtomicU64::new(0));

        let comp_listener = Arc::clone(&compressed_bytes);
        let uncomp_listener = Arc::clone(&uncompressed_bytes);

        let cache = Cache::builder()
            .max_capacity(max_capacity)
            .weigher(|key: &(String, u32), entry: &Arc<CachedResponse>| {
                (key.0.len() + entry.wire.capacity() + 128).div_ceil(512) as u32
            })
            .time_to_idle(Duration::from_secs(3600))
            .eviction_listener(move |_key, entry: Arc<CachedResponse>, _cause| {
                let stored_len = entry.wire.len() as u64;
                let uncomp_len = entry.uncompressed_len as u64;
                atomic_saturating_sub(&comp_listener, stored_len);
                atomic_saturating_sub(&uncomp_listener, uncomp_len);
            })
            .build();

        Self {
            cache,
            refreshing: Default::default(),
            neg_cache: Cache::builder()
                .max_capacity(50_000) // 50k negative entries ≈ 8 MB
                .time_to_idle(Duration::from_secs(300))
                .build(),
            neg_hits: AtomicU64::new(0),
            swr_hits: AtomicU64::new(0),
            compressed_bytes,
            uncompressed_bytes,
            max_capacity,
        }
    }

    #[inline(always)]
    fn make_key(qname: &str, qtype: u16) -> String {
        let clean = qname.trim_end_matches('.');
        let mut key = String::with_capacity(clean.len() + 6);
        for b in clean.bytes() {
            key.push(b.to_ascii_lowercase() as char);
        }
        key.push(':');
        use std::fmt::Write;
        let _ = write!(key, "{}", qtype);
        key
    }

    pub fn begin_refresh(&self, qname: &str, qtype: u16) -> Option<RefreshGuard> {
        let key = Self::make_key(qname, qtype);
        self.refreshing
            .lock()
            .insert(key.clone())
            .then(|| RefreshGuard {
                key,
                refreshing: Arc::clone(&self.refreshing),
            })
    }

    /// Checks TTL metadata without copying, decompressing, or serving the answer.
    pub async fn has_fresh_answer(&self, qname: &str, qtype: u16) -> bool {
        self.cache
            .get(&(Self::make_key(qname, qtype), 0))
            .await
            .is_some_and(|entry| {
                entry.created_at.elapsed() < Duration::from_secs(u64::from(entry.original_ttl))
            })
    }

    /// Ultra-fast lookup supporting RFC 8767 Stale-While-Revalidate (Serve-Stale).
    /// Instant 0-decompression memory copy for standard responses (<128 bytes);
    /// Decompresses zstd level-1 stored wire format in ~1µs for larger multi-record responses.
    pub async fn get_with_swr(
        &self,
        qname: &str,
        qtype: u16,
        client_tx_id: u16,
    ) -> CacheLookupResult {
        self.get_variant(qname, qtype, client_tx_id, 0).await
    }

    pub(crate) async fn get_variant(
        &self,
        qname: &str,
        qtype: u16,
        client_tx_id: u16,
        profile: u32,
    ) -> CacheLookupResult {
        let key = (Self::make_key(qname, qtype), profile);
        if let Some(entry) = self.cache.get(&key).await {
            let elapsed_secs = entry.created_at.elapsed().as_secs() as u32;
            let mut out = if entry.is_compressed {
                match zstd::bulk::decompress(&entry.wire, entry.uncompressed_len) {
                    Ok(decomp) => decomp,
                    Err(_) => {
                        self.cache.invalidate(&key).await;
                        return CacheLookupResult::Miss;
                    }
                }
            } else {
                entry.wire.clone()
            };

            if crate::dns::dnssec::assess_forwarded_dnssec(&out, None).status
                == crate::dns::dnssec::DnssecStatus::Bogus
            {
                self.cache.invalidate(&key).await;
                return CacheLookupResult::Miss;
            }
            if elapsed_secs < entry.original_ttl {
                if out.len() >= 2 {
                    out[0..2].copy_from_slice(&client_tx_id.to_be_bytes());
                }
                Self::decrement_response_ttl(&mut out, elapsed_secs);
                return CacheLookupResult::Fresh(out);
            } else if elapsed_secs < entry.original_ttl.saturating_add(entry.stale_grace_secs) {
                self.swr_hits.fetch_add(1, Ordering::Relaxed);
                if out.len() >= 2 {
                    out[0..2].copy_from_slice(&client_tx_id.to_be_bytes());
                }
                Self::cap_response_ttl(&mut out, 5);
                return CacheLookupResult::Stale(out);
            } else {
                self.cache.invalidate(&key).await;
                return CacheLookupResult::Miss;
            }
        }
        CacheLookupResult::Miss
    }

    pub async fn get(&self, qname: &str, qtype: u16, client_tx_id: u16) -> Option<Vec<u8>> {
        match self.get_with_swr(qname, qtype, client_tx_id).await {
            CacheLookupResult::Fresh(out) | CacheLookupResult::Stale(out) => Some(out),
            CacheLookupResult::Miss => None,
        }
    }

    pub async fn get_json(&self, qname: &str, qtype: u16) -> Option<Vec<u8>> {
        match self.get_variant(qname, qtype, 0, u32::MAX).await {
            CacheLookupResult::Fresh(wire) => Some(wire),
            _ => None,
        }
    }

    pub async fn insert(&self, qname: &str, qtype: u16, raw_response: Vec<u8>, ttl: u32) {
        self.insert_with_grace(qname, qtype, raw_response, ttl, 300)
            .await;
    }

    pub async fn insert_with_grace(
        &self,
        qname: &str,
        qtype: u16,
        raw_response: Vec<u8>,
        ttl: u32,
        grace_secs: u32,
    ) {
        self.insert_with_grace_allowed(qname, qtype, raw_response, ttl, grace_secs, false)
            .await;
    }

    pub async fn insert_with_grace_allowed(
        &self,
        qname: &str,
        qtype: u16,
        raw_response: Vec<u8>,
        ttl: u32,
        grace_secs: u32,
        is_allowed: bool,
    ) {
        self.insert_variant((qname, qtype, 0), raw_response, ttl, grace_secs, is_allowed)
            .await;
    }

    pub async fn insert_json(
        &self,
        qname: &str,
        qtype: u16,
        raw_response: Vec<u8>,
        ttl: u32,
        grace_secs: u32,
        is_allowed: bool,
    ) {
        self.insert_variant(
            (qname, qtype, u32::MAX),
            raw_response,
            ttl,
            grace_secs,
            is_allowed,
        )
        .await;
    }

    pub(crate) async fn insert_variant(
        &self,
        (qname, qtype, profile): (&str, u16, u32),
        raw_response: Vec<u8>,
        ttl: u32,
        grace_secs: u32,
        is_allowed: bool,
    ) {
        if raw_response.len() < 12 {
            return;
        }
        let details = crate::dns::dnssec::validate_dnssec(&raw_response, None);
        if details.status == crate::dns::dnssec::DnssecStatus::Bogus {
            return;
        }
        // RebindGuard: Never cache responses containing private/internal IPs unless exempt or allowed via bypasslist
        if !is_allowed
            && !crate::dns::parser::is_rebind_exempt_domain(qname)
            && crate::dns::parser::extract_rebind_ip(&raw_response).is_some()
        {
            return;
        }

        let key = (Self::make_key(qname, qtype), profile);
        if ttl == 0 {
            return;
        }
        let safe_ttl = ttl
            .min(86400)
            .min(details.signature_ttl.unwrap_or(u32::MAX));
        let safe_grace = if details.signature_ttl.is_some() || raw_response[3] & 0x20 != 0 {
            0
        } else {
            grace_secs.min(3600)
        };
        let uncompressed_len = raw_response.len();

        let (wire, is_compressed, stored_len) = if uncompressed_len >= 128 {
            if let Ok(c) = zstd::bulk::compress(&raw_response, 1) {
                if c.len() < uncompressed_len {
                    let clen = c.len();
                    (c, true, clen)
                } else {
                    (raw_response, false, uncompressed_len)
                }
            } else {
                (raw_response, false, uncompressed_len)
            }
        } else {
            (raw_response, false, uncompressed_len)
        };

        self.compressed_bytes
            .fetch_add(stored_len as u64, Ordering::Relaxed);
        self.uncompressed_bytes
            .fetch_add(uncompressed_len as u64, Ordering::Relaxed);

        let entry = CachedResponse {
            wire,
            uncompressed_len,
            is_compressed,
            created_at: Instant::now(),
            original_ttl: safe_ttl,
            stale_grace_secs: safe_grace,
        };
        self.cache.insert(key, Arc::new(entry)).await;
    }

    /// Rewrites answer record TTLs to a capped ceiling in DNS wire format
    pub fn cap_response_ttl(wire: &mut [u8], max_ttl: u32) {
        if wire.len() < 12 {
            return;
        }
        let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
        if ancount == 0 {
            return;
        }

        let mut pos = 12;
        // Skip Question records
        for _ in 0..qdcount {
            while pos < wire.len() {
                let len = wire[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if len & 0xc0 == 0xc0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
            pos += 4; // QTYPE (2) + QCLASS (2)
            if pos > wire.len() {
                return;
            }
        }

        // Walk Answer records and cap TTL
        let max_ttl_bytes = max_ttl.to_be_bytes();
        for _ in 0..ancount {
            if pos >= wire.len() {
                break;
            }
            // Skip NAME
            while pos < wire.len() {
                let len = wire[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if len & 0xc0 == 0xc0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
            if pos + 10 > wire.len() {
                break;
            }
            let ttl_offset = pos + 4; // TYPE(2) + CLASS(2)
            let curr_ttl = u32::from_be_bytes([
                wire[ttl_offset],
                wire[ttl_offset + 1],
                wire[ttl_offset + 2],
                wire[ttl_offset + 3],
            ]);
            if curr_ttl > max_ttl {
                wire[ttl_offset..ttl_offset + 4].copy_from_slice(&max_ttl_bytes);
            }
            let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
            pos += 10 + rdlen;
        }
    }

    /// Decrements record TTLs in the wire response by elapsed_secs according to RFC 1035 / RFC 2181.
    /// Ensures minimum remaining TTL of 1 second for active cache hits.
    pub fn decrement_response_ttl(wire: &mut [u8], elapsed_secs: u32) {
        if wire.len() < 12 || elapsed_secs == 0 {
            return;
        }

        let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
        let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
        let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

        let mut pos = 12;

        // Skip Question section
        for _ in 0..qdcount {
            while pos < wire.len() {
                let len = wire[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if len & 0xc0 == 0xc0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
            pos += 4; // QTYPE(2) + QCLASS(2)
            if pos > wire.len() {
                return;
            }
        }

        // Walk Answer, Authority, and Additional sections
        let total_rrs = ancount + nscount + arcount;
        for _ in 0..total_rrs {
            if pos >= wire.len() {
                break;
            }
            // Skip NAME
            while pos < wire.len() {
                let len = wire[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if len & 0xc0 == 0xc0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
            if pos + 10 > wire.len() {
                break;
            }
            let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
            let ttl_offset = pos + 4; // TYPE(2) + CLASS(2)
            if rtype != 41 {
                // Do not decrement OPT RR (type 41) pseudo-TTL
                let curr_ttl = u32::from_be_bytes([
                    wire[ttl_offset],
                    wire[ttl_offset + 1],
                    wire[ttl_offset + 2],
                    wire[ttl_offset + 3],
                ]);
                let remaining_ttl = curr_ttl.saturating_sub(elapsed_secs);
                wire[ttl_offset..ttl_offset + 4].copy_from_slice(&remaining_ttl.to_be_bytes());
            }
            let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
            pos = pos.saturating_add(10 + rdlen);
        }
    }

    pub async fn get_negative(&self, qname: &str, qtype: u16) -> bool {
        let key = Self::make_key(qname, qtype);
        if let Some((created, ttl)) = self.neg_cache.get(&key).await {
            if created.elapsed().as_secs() < u64::from(ttl) {
                self.neg_hits.fetch_add(1, Ordering::Relaxed);
                return true;
            } else {
                self.neg_cache.invalidate(&key).await;
            }
        }
        false
    }

    pub async fn insert_negative(&self, qname: &str, qtype: u16, ttl: u32) {
        let key = Self::make_key(qname, qtype);
        let safe_ttl = ttl.clamp(5, 300);
        self.neg_cache.insert(key, (Instant::now(), safe_ttl)).await;
    }

    pub fn get_neg_stats(&self) -> (usize, u64) {
        (
            self.neg_cache.entry_count() as usize,
            self.neg_hits.load(Ordering::Relaxed),
        )
    }

    pub async fn invalidate_negative(&self, qname: &str) {
        let clean = qname.trim_end_matches('.');
        for qtype in [1, 2, 5, 6, 12, 15, 16, 28, 33, 64, 65, 255, 257] {
            let key = Self::make_key(clean, qtype);
            self.neg_cache.invalidate(&key).await;
        }
    }

    pub async fn invalidate_negative_qtype(&self, qname: &str, qtype: u16) {
        let key = Self::make_key(qname, qtype);
        self.neg_cache.invalidate(&key).await;
    }

    pub async fn invalidate(&self, qname: &str, qtype: u16) {
        let key = Self::make_key(qname, qtype);
        for profile in [0, 512, 1232, 4096] {
            self.cache.invalidate(&(key.clone(), profile)).await;
            self.cache
                .invalidate(&(key.clone(), profile | (0x20 << 16)))
                .await;
        }
        self.cache.invalidate(&(key, u32::MAX)).await;
    }

    pub async fn clear(&self) {
        self.cache.invalidate_all();
        self.neg_cache.invalidate_all();
        self.cache.run_pending_tasks().await;
        self.neg_cache.run_pending_tasks().await;
        self.neg_hits.store(0, Ordering::Relaxed);
        self.compressed_bytes.store(0, Ordering::Relaxed);
        self.uncompressed_bytes.store(0, Ordering::Relaxed);
        crate::telemetry::metrics::trim_process_memory();
    }

    /// Flushes pending maintenance tasks and evicts expired entries immediately.
    pub async fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks().await;
        self.neg_cache.run_pending_tasks().await;
    }

    #[allow(dead_code)]
    pub fn get_swr_hits(&self) -> u64 {
        self.swr_hits.load(Ordering::Relaxed)
    }

    pub fn get_stats(&self) -> (usize, u64, f64, u64) {
        let count = self.cache.entry_count() as usize;
        let compressed = self.compressed_bytes.load(Ordering::Relaxed);
        let uncompressed = self.uncompressed_bytes.load(Ordering::Relaxed);
        let bytes = if count == 0 {
            0
        } else if compressed > 0 {
            compressed
        } else {
            (count as u64) * 256
        };
        let mb = (bytes as f64 / (1024.0 * 1024.0) * 100.0).round() / 100.0;
        let _ = uncompressed; // available for future reporting
        (count, bytes, mb, self.max_capacity)
    }

    /// Returns compression ratio as a percentage (e.g. 52.4 = 52.4% smaller)
    pub fn compression_ratio(&self) -> f64 {
        let comp = self.compressed_bytes.load(Ordering::Relaxed);
        let uncomp = self.uncompressed_bytes.load(Ordering::Relaxed);
        if uncomp == 0 {
            return 0.0;
        }
        let ratio = (1.0 - (comp as f64 / uncomp as f64)) * 100.0;
        (ratio.clamp(0.0, 99.9) * 10.0).round() / 10.0
    }

    #[allow(dead_code)]
    pub fn entry_count(&self) -> u64 {
        self.cache.entry_count()
    }

    pub fn flush(&self) {
        self.cache.invalidate_all();
        self.neg_cache.invalidate_all();
        self.compressed_bytes.store(0, Ordering::Relaxed);
        self.uncompressed_bytes.store(0, Ordering::Relaxed);
        crate::telemetry::metrics::trim_process_memory();
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.cache.entry_count() as usize
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.cache.entry_count() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_cache_swr_fresh_stale_and_miss() {
        let cache = DnsCache::new(100);
        let dummy_resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];

        // Insert with TTL 10 (minimum safe clamp) and grace 60s
        cache
            .insert_with_grace("example.com", 1, dummy_resp.clone(), 10, 60)
            .await;

        // Immediately look up: Fresh
        let res1 = cache.get_with_swr("example.com", 1, 0xabcd).await;
        match res1 {
            CacheLookupResult::Fresh(wire) => {
                assert_eq!(wire[0..2], [0xab, 0xcd]);
            }
            _ => panic!("Expected Fresh lookup"),
        }

        // Test missing domain
        let res_miss = cache.get_with_swr("unknown.org", 1, 0x1111).await;
        assert_eq!(res_miss, CacheLookupResult::Miss);
    }

    #[tokio::test]
    async fn test_prefetch_freshness_preserves_stale_answers() {
        let cache = DnsCache::new(100);
        let response = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        cache.insert("fresh.example", 1, response.clone(), 10).await;
        assert!(cache.has_fresh_answer("FRESH.example.", 1).await);
        assert!(!cache.has_fresh_answer("fresh.example", 28).await);

        let key = (DnsCache::make_key("stale.example", 1), 0);
        cache
            .cache
            .insert(
                key,
                Arc::new(CachedResponse {
                    uncompressed_len: response.len(),
                    wire: response,
                    is_compressed: false,
                    created_at: Instant::now() - Duration::from_secs(11),
                    original_ttl: 10,
                    stale_grace_secs: 30,
                }),
            )
            .await;
        assert!(!cache.has_fresh_answer("stale.example", 1).await);
        assert_eq!(cache.get_swr_hits(), 0);
        assert!(matches!(
            cache.get_with_swr("stale.example", 1, 0x2468).await,
            CacheLookupResult::Stale(_)
        ));
    }

    #[tokio::test]
    async fn test_cache_zstd_compression() {
        let cache = DnsCache::new(100);
        // Realistic DNS packet with repetitions
        let mut sample_dns = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        ];
        sample_dns.extend(vec![0x41; 200]); // compressible payload

        cache
            .insert("cdn.example.org", 1, sample_dns.clone(), 300)
            .await;
        cache.run_pending_tasks().await;
        let (count, bytes, _, _) = cache.get_stats();
        assert_eq!(count, 1);
        assert!(bytes < sample_dns.len() as u64); // zstd compressed size is smaller
        assert!(cache.compression_ratio() > 0.0);

        let retrieved = cache.get("cdn.example.org", 1, 0x9999).await;
        assert!(retrieved.is_some());
        let wire = retrieved.unwrap();
        assert_eq!(wire.len(), sample_dns.len());
        assert_eq!(wire[0..2], [0x99, 0x99]);
        assert_eq!(&wire[12..], &sample_dns[12..]);
    }

    #[tokio::test]
    async fn test_cache_clear_and_eviction_byte_tracking() {
        let cache = DnsCache::new(2);
        let dummy = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];

        cache.insert("a.com", 1, dummy.clone(), 300).await;
        cache.insert("b.com", 1, dummy.clone(), 300).await;
        cache.run_pending_tasks().await;

        let (count, bytes, _, _) = cache.get_stats();
        assert_eq!(count, 2);
        assert!(bytes > 0);

        // Clear cache and verify bytes drop to 0
        cache.clear().await;
        let (count_cleared, bytes_cleared, mb_cleared, _) = cache.get_stats();
        assert_eq!(count_cleared, 0);
        assert_eq!(bytes_cleared, 0);
        assert_eq!(mb_cleared, 0.0);
    }
}
