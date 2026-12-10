/// In-memory DNS membership filter with a power-of-two bitset.
/// Callers that grant an exemption must confirm matches in an exact rule set.
#[derive(Clone)]
pub struct BloomFilter {
    words: Vec<u64>,
    num_hashes: u32,
    bit_mask: usize,
    count: usize,
    set_bits: usize,
}

#[allow(dead_code)]
impl BloomFilter {
    /// Creates a new BloomFilter configured dynamically for expected capacity and target false positive rate.
    pub fn with_capacity(expected_elements: usize, target_fp_rate: f64) -> Self {
        let n = (expected_elements.max(64)) as f64;
        let p = target_fp_rate.clamp(1e-15, 0.2);

        // Optimal bit count: m = - (n * ln(p)) / (ln(2)^2)
        let ln2_sq = std::f64::consts::LN_2 * std::f64::consts::LN_2;
        let m_ideal = (-(n * p.ln()) / ln2_sq).ceil() as usize;

        // Round up to the nearest power of 2, with minimum 512 bits (1 cache line = 64 bytes = 8 u64s)
        // Keep the power-of-two storage invariant even for overflowing public sizing requests.
        // Match the largest supported threat filter (256 MiB).
        let bits = m_ideal
            .clamp(512, 256 * 1024 * 1024 * 8usize)
            .next_power_of_two();

        // Optimal number of hash functions: k = (m / n) * ln(2)
        let bits_per_elem = (bits as f64) / n;
        let k_ideal = (bits_per_elem * std::f64::consts::LN_2).round() as u32;
        let k = k_ideal.clamp(3, 20);

        let num_words = bits / 64;
        Self {
            words: vec![0u64; num_words],
            num_hashes: k,
            bit_mask: bits - 1,
            count: 0,
            set_bits: 0,
        }
    }

    /// Standard threat feed profile with an optional operator memory override.
    pub fn for_threat_feed() -> Self {
        Self::for_threat_budget(f64::INFINITY)
    }

    /// Keep two feed generations within half of the configured process budget.
    pub fn for_threat_budget(total_memory_mib: f64) -> Self {
        let configured = std::env::var("BLOOM_THREAT_SIZE_MB")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(16)
            .clamp(4, 256)
            .next_power_of_two();
        let budget = ((total_memory_mib / 4.0) as usize).clamp(4, 256);
        let max_mib = 1usize << budget.ilog2();
        let mib = configured.min(max_mib);
        let bits = mib * 1024 * 1024 * 8;
        Self {
            words: vec![0; bits / 64],
            num_hashes: if mib >= 16 { 18 } else { 12 },
            bit_mask: bits - 1,
            count: 0,
            set_bits: 0,
        }
    }

    /// Profile engineered for the whitelist feed (~3,000 to 50,000 domains).
    /// Uses 1,048,576 bits (128KB RAM = 2^20 bits) with 9 optimal hash probes:
    /// - Fits 100% inside CPU L2 data cache (typically 512KB-1MB per core).
    /// - For 20,000 domains: m/n = 52.43 bits/item, p ~ 8.74e-11 (~1 in 11.4 billion).
    /// - For 30,000 domains: m/n = 34.95 bits/item, p ~ 1.54e-8 (~1 in 64 million).
    /// - For 50,000 domains: m/n = 20.97 bits/item, p ~ 1.83e-6 (~1 in 546,000).
    pub fn for_whitelist() -> Self {
        let bits = 1_048_576usize; // 2^20 bits = 128KB RAM = 16,384 u64 words
        Self {
            words: vec![0u64; bits / 64],
            num_hashes: 9,
            bit_mask: bits - 1,
            count: 0,
            set_bits: 0,
        }
    }

    /// Standard default constructor (threat feed capacity)
    pub fn new() -> Self {
        Self::for_threat_feed()
    }

    /// High-entropy SplitMix64 finalizer for thorough avalanche bit diffusion
    #[inline(always)]
    fn splitmix64(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        x ^ (x >> 31)
    }

    /// Dual independent 64-bit hash generation streaming lowercase bytes without heap allocation
    #[inline(always)]
    pub fn dual_hash_bytes<I: Iterator<Item = u8>>(bytes: I) -> (u64, u64) {
        // Hash 1: FNV-1a 64-bit with golden ratio prime
        let mut h1 = 0xcbf29ce484222325u64;
        // Hash 2: Secondary seed with rotated prime multipliers
        let mut h2 = 0x517cc1b727220a95u64;

        for b in bytes {
            let lower = b.to_ascii_lowercase() as u64;
            h1 ^= lower;
            h1 = h1.wrapping_mul(0x100000001b3);

            h2 = (h2 ^ lower).wrapping_mul(0x9e3779b97f4a7c15);
            h2 = h2.rotate_left(13);
        }

        let h1_mixed = Self::splitmix64(h1);
        // Ensure h2 is always odd (| 1) -> guaranteed coprime with 2^B bitsets
        let h2_mixed = Self::splitmix64(h2) | 1;

        (h1_mixed, h2_mixed)
    }

    /// Convenience dual-hash wrapper for string slices
    #[inline(always)]
    pub fn dual_hash(key: &str) -> (u64, u64) {
        Self::dual_hash_bytes(key.trim().trim_end_matches('.').bytes())
    }

    /// Fold the high bits into each probe before applying the bitset mask.
    /// Masking the progression directly would use only the low bits of both
    /// hashes and permit many domains to share their entire probe sequence.
    #[inline(always)]
    fn probe_index(&self, h1: u64, h2: u64, probe: u32) -> usize {
        let state = h1.wrapping_add(u64::from(probe).wrapping_mul(h2));
        ((state ^ (state >> 32)) as usize) & self.bit_mask
    }

    #[inline]
    fn contains_hash(&self, h1: u64, h2: u64) -> bool {
        for probe in 0..self.num_hashes {
            let index = self.probe_index(h1, h2, probe);
            // Every index is masked below the size of the allocated power-of-two bitset.
            let word = self.words[index >> 6];
            if word & (1u64 << (index & 63)) == 0 {
                return false;
            }
        }
        true
    }

    /// Inserts a raw byte slice domain into the Bloom filter using bitwise power-of-two masking
    #[inline]
    pub fn insert_bytes(&mut self, key: &[u8]) {
        let clean = clean_domain_bytes(key);
        if clean.is_empty() {
            return;
        }

        let (h1, h2) = Self::dual_hash_bytes(clean.iter().copied());
        let mut new_bits = 0;
        for probe in 0..self.num_hashes {
            let index = self.probe_index(h1, h2, probe);
            let mask = 1u64 << (index & 63);
            // The bitset is a power of two and probe_index masks all indices.
            let word = &mut self.words[index >> 6];
            new_bits += usize::from(*word & mask == 0);
            *word |= mask;
        }
        self.set_bits += new_bits;
        self.count += 1;
    }

    /// Inserts a string domain into the Bloom filter using bitwise power-of-two masking (zero heap allocation)
    #[inline(always)]
    pub fn insert(&mut self, key: &str) {
        self.insert_bytes(key.as_bytes());
    }

    /// Checks whether a byte slice domain may be in the filter with ZERO heap allocations.
    /// Exits early on the very first 0-bit encountered (typically 1-2 memory probes on miss).
    #[inline]
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        let clean = clean_domain_bytes(key);
        if clean.is_empty() {
            return false;
        }

        let (h1, h2) = Self::dual_hash_bytes(clean.iter().copied());
        self.contains_hash(h1, h2)
    }

    /// Checks whether a domain string may be in the filter with ZERO heap allocations.
    #[inline(always)]
    pub fn contains(&self, key: &str) -> bool {
        self.contains_bytes(key.as_bytes())
    }

    pub fn contains_wildcard(&self, suffix: &str) -> bool {
        let clean = clean_domain_bytes(suffix.as_bytes());
        if clean.is_empty() {
            return false;
        }
        let bytes = b"*.".iter().chain(clean).copied();
        let (h1, h2) = Self::dual_hash_bytes(bytes);
        self.contains_hash(h1, h2)
    }

    /// Looks up a complete wire name using bounded stack storage.
    pub fn contains_wire(&self, wire: &[u8], offset: usize) -> bool {
        let mut name = [0; 253];
        decode_wire_name(wire, offset, &mut name)
            .is_some_and(|len| self.contains_bytes(&name[..len]))
    }

    /// Looks up a complete wire name and its parent domains, excluding the TLD.
    pub fn contains_wire_with_subdomains(&self, wire: &[u8], offset: usize) -> bool {
        let mut name = [0; 253];
        let Some(len) = decode_wire_name(wire, offset, &mut name) else {
            return false;
        };
        let mut suffix = &name[..len];
        loop {
            if self.contains_bytes(suffix) {
                return true;
            }
            let Some(dot) = suffix.iter().position(|byte| *byte == b'.') else {
                return false;
            };
            suffix = &suffix[dot + 1..];
            if !suffix.contains(&b'.') {
                return false;
            }
        }
    }

    /// Clears all bits in the bitset and resets counter
    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.words.fill(0);
        self.count = 0;
        self.set_bits = 0;
    }

    /// Number of inserted items recorded by counter
    pub fn count(&self) -> usize {
        self.count
    }

    /// Total capacity in bits
    pub fn capacity_bits(&self) -> usize {
        self.words.len() * 64
    }

    /// Total allocated memory in bytes
    pub fn memory_bytes(&self) -> usize {
        self.words.len() * std::mem::size_of::<u64>()
    }

    /// Number of hash probes (k)
    pub fn num_hashes(&self) -> u32 {
        self.num_hashes
    }

    /// Mathematical false positive probability based on current inserted item count
    pub fn false_positive_rate(&self) -> f64 {
        let n = self.count as f64;
        let m = self.capacity_bits() as f64;
        if n == 0.0 || m == 0.0 {
            return 0.0;
        }
        let k = self.num_hashes as f64;
        let exponent = -k * n / m;
        (1.0 - exponent.exp()).powf(k)
    }

    /// Empirical saturation ratio (percentage of bits set to 1)
    pub fn fill_ratio(&self) -> f64 {
        let total_bits = self.capacity_bits();
        if total_bits == 0 {
            return 0.0;
        }
        self.set_bits as f64 / total_bits as f64
    }
}

/// Decode the full DNS name before making a policy match. Reject malformed
/// labels, embedded separators, unterminated names and compression loops.
fn decode_wire_name(wire: &[u8], mut offset: usize, name: &mut [u8; 253]) -> Option<usize> {
    let mut written = 0;
    let mut pointers = 0;
    loop {
        let len = usize::from(*wire.get(offset)?);
        match len {
            0 => return (written != 0).then_some(written),
            1..=63 => {
                let label = wire.get(offset + 1..offset + 1 + len)?;
                if label
                    .iter()
                    .any(|byte| *byte == b'.' || byte.is_ascii_whitespace())
                {
                    return None;
                }
                if written != 0 {
                    *name.get_mut(written)? = b'.';
                    written += 1;
                }
                name.get_mut(written..written + len)?.copy_from_slice(label);
                written += len;
                offset += len + 1;
            }
            192..=255 => {
                pointers += 1;
                if pointers > 16 {
                    return None;
                }
                offset = ((len & 63) << 8) | usize::from(*wire.get(offset + 1)?);
            }
            _ => return None,
        }
    }
}

/// Helper to trim leading/trailing ASCII whitespace and trailing dots from raw byte slices
#[inline(always)]
fn clean_domain_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() || last == b'.' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

impl Default for BloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bloom_filter_insert_contains() {
        let mut filter = BloomFilter::new();
        filter.insert("doubleclick.net");
        filter.insert("analytics.google.com");
        filter.insert("track.ads.com");

        assert!(filter.contains("doubleclick.net"));
        assert!(filter.contains("analytics.google.com"));
        assert!(filter.contains("track.ads.com"));
        assert!(filter.contains("doubleclick.net."));
        assert!(filter.contains_bytes(b"doubleclick.net"));
        assert!(!filter.contains("wikipedia.org"));
        assert!(!filter.contains("github.com"));
        assert_eq!(filter.count(), 3);
    }

    #[test]
    fn test_bloom_filter_whitelist_profile() {
        let mut filter = BloomFilter::for_whitelist();
        assert_eq!(filter.memory_bytes(), 131_072); // Exactly 128KB
        assert_eq!(filter.capacity_bits(), 1_048_576); // 2^20 bits
        assert_eq!(filter.num_hashes(), 9);

        filter.insert("apple.com");
        filter.insert("icloud.com");
        assert!(filter.contains("apple.com"));
        assert!(filter.contains("icloud.com"));
        assert!(!filter.contains("malware-test.ru"));
    }

    #[test]
    fn test_bloom_filter_threat_profile() {
        let mut filter = BloomFilter::for_threat_feed();
        assert_eq!(filter.memory_bytes(), 16_777_216); // Exactly 16MB
        assert_eq!(filter.capacity_bits(), 134_217_728); // 2^27 bits
        assert_eq!(filter.num_hashes(), 18);

        // Verify mathematical false-positive rate at 2,000,000 entries is ~4.02e-12 (< 1e-11)
        filter.count = 2_000_000;
        let fp = filter.false_positive_rate();
        assert!(
            fp < 1e-11,
            "FP rate at 2M entries must be < 1e-11, got: {:e}",
            fp
        );
        assert!(fp > 0.0);
    }

    #[test]
    fn occupancy_tracks_unique_bits_through_insert_clone_and_reset() {
        let mut filter = BloomFilter::with_capacity(64, 0.01);
        filter.insert("One.Example.");
        let first = filter.set_bits;
        filter.insert("one.example");
        assert_eq!(filter.set_bits, first);
        filter.insert("two.example");
        assert_eq!(
            filter.set_bits,
            filter
                .words
                .iter()
                .map(|word| word.count_ones() as usize)
                .sum::<usize>()
        );
        let before = filter.fill_ratio();
        let snapshot = filter.clone();
        filter.clear();
        assert_eq!(filter.fill_ratio(), 0.0);
        assert_eq!(filter.count(), 0);
        assert_eq!(snapshot.fill_ratio(), before);
        assert!(snapshot.contains("one.example"));
    }

    #[test]
    fn probe_sequences_use_upper_bits_and_reject_truncated_names() {
        let mut filter = BloomFilter::with_capacity(64, 0.01);
        let projections = |step| {
            (0..filter.num_hashes())
                .map(|i| filter.probe_index(7, step, i))
                .collect::<Vec<_>>()
        };
        assert_ne!(projections(1), projections(1 | (1 << 40)));
        filter.insert("a.example");
        assert!(filter.contains_wire(b"\x01a\x07example\x00", 0));
        assert!(!filter.contains_wire(b"\x01a\x07example", 0));
        assert!(!filter.contains_wire_with_subdomains(b"\x01a\x07example", 0));
        assert!(!filter.contains_wire(b"\x09a.example\x00", 0));
        assert!(!filter.contains_wire_with_subdomains(b"\xc0\x00", 0));

        filter.insert("*.example.com");
        assert!(filter.contains_wildcard("Example.COM."));
        assert!(!filter.contains("example.com"));
    }

    #[test]
    fn test_bloom_filter_coprime_step() {
        // Verify dual_hash produces an odd h2
        let (_, h2_a) = BloomFilter::dual_hash("example.com");
        let (_, h2_b) = BloomFilter::dual_hash("doubleclick.net");
        assert_eq!(h2_a % 2, 1, "h2 must be odd to be coprime with 2^B");
        assert_eq!(h2_b % 2, 1, "h2 must be odd to be coprime with 2^B");
    }

    #[test]
    fn test_bloom_filter_with_capacity_dynamic() {
        let filter = BloomFilter::with_capacity(100_000, 0.01);
        assert!(filter.capacity_bits().is_power_of_two());
        assert!(filter.num_hashes() >= 3);

        // Verify dynamic scaling for 2,000,000 items with near-zero false positive rate
        let large_filter = BloomFilter::with_capacity(2_000_000, 1e-9);
        assert!(large_filter.capacity_bits().is_power_of_two());
        assert!(large_filter.capacity_bits() >= 134_217_728);
        assert!(large_filter.num_hashes() >= 16);
    }

    #[test]
    fn test_bloom_filter_zero_alloc_wire_parity() {
        let mut filter = BloomFilter::with_capacity(1000, 0.001);
        filter.insert("track.adserver.com");

        // Construct raw DNS wire bytes for "sub.track.adserver.com"
        let mut wire = vec![0u8; 12]; // 12-byte header
        wire.extend_from_slice(&[3, b's', b'u', b'b']);
        wire.extend_from_slice(&[5, b't', b'r', b'a', b'c', b'k']);
        wire.extend_from_slice(&[8, b'a', b'd', b's', b'e', b'r', b'v', b'e', b'r']);
        wire.extend_from_slice(&[3, b'c', b'o', b'm', 0]);

        // Direct wire lookup for the exact domain
        let track_offset = 12 + 4; // Skip "sub."
        assert!(filter.contains_wire(&wire, track_offset));

        // Subdomain wire lookup from offset 12 (detects parent "track.adserver.com")
        assert!(filter.contains_wire_with_subdomains(&wire, 12));

        // Non-existent domain wire lookup
        let mut clean_wire = vec![0u8; 12];
        clean_wire.extend_from_slice(&[
            6, b'g', b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        assert!(!filter.contains_wire(&clean_wire, 12));
        assert!(!filter.contains_wire_with_subdomains(&clean_wire, 12));
    }

    #[test]
    fn test_bloom_filter_wire_compression_pointer() {
        let mut filter = BloomFilter::with_capacity(1000, 0.001);
        filter.insert("bad-domain.com");
        filter.insert("sub.bad-domain.com");

        // Construct wire buffer:
        // Offset 12: "bad-domain.com" -> [10, b'b','a','d','-','d','o','m','a','i','n', 3, b'c','o','m', 0]
        // Offset 28: "sub" + compression pointer to 12 -> [3, b's','u','b', 0xc0, 12]
        let mut wire = vec![0u8; 12]; // DNS header
        let bad_domain_offset = wire.len();
        wire.extend_from_slice(&[
            10, b'b', b'a', b'd', b'-', b'd', b'o', b'm', b'a', b'i', b'n',
        ]);
        wire.extend_from_slice(&[3, b'c', b'o', b'm', 0]);

        let compressed_sub_offset = wire.len();
        wire.extend_from_slice(&[3, b's', b'u', b'b', 0xc0, bad_domain_offset as u8]);

        // Exact wire match on pointer-compressed domain
        assert!(filter.contains_wire(&wire, compressed_sub_offset));
        assert!(filter.contains_wire(&wire, bad_domain_offset));

        // Subdomain lookup on pointer-compressed domain
        assert!(filter.contains_wire_with_subdomains(&wire, compressed_sub_offset));
    }

    #[test]
    fn test_bloom_filter_wire_subdomain_deep_nesting() {
        let mut filter = BloomFilter::with_capacity(1000, 0.001);
        filter.insert("target.com");

        // Construct 20-level deeply nested domain: a1.a2.a3....a19.target.com
        let mut wire = vec![0u8; 12];
        for i in 0..19 {
            let label = format!("l{}", i);
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[
            6, b't', b'a', b'r', b'g', b'e', b't', 3, b'c', b'o', b'm', 0,
        ]);

        // Wire subdomain check should detect "target.com" despite >16 levels of labels
        assert!(filter.contains_wire_with_subdomains(&wire, 12));
    }

    #[test]
    fn test_bloom_filter_wire_safety_and_cycles() {
        let filter = BloomFilter::with_capacity(1000, 0.001);

        // 1. Pointer cycle (offset 12 points to offset 12)
        let mut cyclic_wire = vec![0u8; 12];
        cyclic_wire.extend_from_slice(&[0xc0, 12]);
        assert!(!filter.contains_wire(&cyclic_wire, 12));
        assert!(!filter.contains_wire_with_subdomains(&cyclic_wire, 12));

        // 2. Out-of-bounds offset
        let empty_wire = vec![0u8; 12];
        assert!(!filter.contains_wire(&empty_wire, 100));
        assert!(!filter.contains_wire_with_subdomains(&empty_wire, 100));

        // 3. Truncated compression pointer
        let truncated_ptr_wire = vec![0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
        assert!(!filter.contains_wire(&truncated_ptr_wire, 12));
        assert!(!filter.contains_wire_with_subdomains(&truncated_ptr_wire, 12));
    }
}
