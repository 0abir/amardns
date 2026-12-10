// Exercise wire parsing, forwarding assessment, and the signed IANA anchor inputs.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    const SIGNED_XML: &[u8] = include_bytes!("../../tests/fixtures/root-anchors.xml");
    if data.starts_with(b"<")
        && let Ok(xml) = std::str::from_utf8(data)
    {
        let _ = amardns::dns::dnssec::parse_iana_root_anchors_xml(xml, Some(1_750_000_000));
    }
    if data.first() == Some(&0x30) {
        let _ = amardns::dns::pkcs7::verify_iana_root_anchors_smime(SIGNED_XML, data);
    }

    // 1. Full DNSSEC extraction pipeline (RRSIG/DNSKEY/DS/NSEC/NSEC3)
    let extracted = amardns::dns::dnssec::extract_dnssec_records(data);

    // 2. Packet-only assessment with no upstream trust.
    let _ = amardns::dns::dnssec::validate_dnssec(data, Some(1_700_000_000));

    // 3. Individual RDATA parsers
    let _ = amardns::dns::dnssec::parse_rrsig_rdata(data, "example.com.".to_string());
    let _ = amardns::dns::dnssec::parse_dnskey_rdata(data, "example.com.".to_string());
    let _ = amardns::dns::dnssec::parse_ds_rdata(data, "example.com.".to_string());

    // 4. NSEC3 hash function with extracted parameters
    if !extracted.nsec3s.is_empty() {
        let n = &extracted.nsec3s[0];
        let _ = amardns::dns::dnssec::hash_nsec3_name(
            "fuzz.example.com",
            n.hash_algorithm,
            n.iterations.min(50), // cap iterations to avoid extreme CPU in fuzzing
            &n.salt,
        );
    } else {
        // Default: SHA-1 with empty salt
        let _ = amardns::dns::dnssec::hash_nsec3_name("fuzz.example.com", 1, 0, &[]);
    }

    // 5. DS digest calculation
    if let Some(dnskey) = amardns::dns::dnssec::parse_dnskey_rdata(data, ".".to_string()) {
        let _ = amardns::dns::dnssec::calculate_ds_digest(".", &dnskey, 2);
        let _ = amardns::dns::dnssec::calculate_ds_digest(".", &dnskey, 4);
    }
});
