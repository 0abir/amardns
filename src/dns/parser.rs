use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ParsedDnsQuery {
    pub tx_id: u16,
    pub flags: u16,
    pub question: Option<DnsQuestion>,
    pub question_bytes_len: usize,
}

/// Safely parses a domain name from a DNS buffer starting at `pos`, following compression pointers.
/// Returns `Some((domain_name, next_stream_pos))` where `next_stream_pos` is the position
/// in the original packet stream immediately following the domain name (or the first pointer).
/// By default, enables full RFC 1035 / RFC 2181 8-bit octet decoding with presentation escaping.
pub fn parse_name_with_offset(buf: &[u8], pos: usize) -> Option<(String, usize)> {
    parse_name_with_offset_opts(buf, pos, true)
}

/// Parses a domain name from a DNS buffer with configurable 8-bit RFC 1035 compliance vs legacy strict hostname mode.
///
/// - When `allow_8bit` is true (RFC 1035 / RFC 2181 mode):
///   Permits all 8-bit octets within 1..=63 byte labels up to 255 total wire octets.
///   Applies RFC 1035 §5.1 / RFC 4343 presentation escaping:
///   - ASCII letters are normalized to lowercase for canonical DNS matching.
///   - Printable ASCII (except `.` and `\`) is emitted directly.
///   - Dots inside labels are escaped as `\.`
///   - Backslashes are escaped as `\\`
///   - Control characters (< 0x20 and 0x7F) are escaped as `\DDD` decimal escapes.
///   - Valid UTF-8 sequences (>= 0x80) are decoded as unicode characters.
///   - Invalid UTF-8 octets are escaped as `\DDD`.
/// - When `allow_8bit` is false (legacy strict RFC 1123 hostname mode):
///   Labels are restricted to `[a-zA-Z0-9-_*]`.
pub fn parse_name_with_offset_opts(
    buf: &[u8],
    mut pos: usize,
    allow_8bit: bool,
) -> Option<(String, usize)> {
    let mut name = String::with_capacity(64);
    let mut jumps = 0;
    let mut next_pos = None;
    let mut terminated = false;
    let mut label_count = 0;
    let mut total_wire_len = 0;

    while pos < buf.len() {
        label_count += 1;
        if label_count > 128 || jumps > 16 {
            return None; // Loop or excessive depth detected
        }
        let len = buf[pos] as usize;
        if len == 0 {
            terminated = true;
            total_wire_len += 1;
            if total_wire_len > 255 {
                return None;
            }
            if next_pos.is_none() {
                next_pos = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = ((len & 0x3f) << 8) | (buf[pos + 1] as usize);
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            if ptr >= buf.len() {
                return None; // Invalid pointer offset
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None; // Reserved label types per RFC 6891
        }
        if len > 63 {
            return None; // RFC 1035 max label length is 63 octets
        }
        pos += 1;
        if pos + len > buf.len() {
            return None;
        }
        total_wire_len += 1 + len;
        if total_wire_len > 255 {
            return None; // RFC 1035 max wire domain length is 255 octets
        }
        if !name.is_empty() {
            name.push('.');
        }

        let label_bytes = &buf[pos..pos + len];
        if !allow_8bit {
            for &b in label_bytes {
                if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'*') {
                    return None; // Strict RFC 1123 hostname charset validation
                }
                name.push((b as char).to_ascii_lowercase());
            }
        } else {
            let mut i = 0;
            while i < label_bytes.len() {
                let b = label_bytes[i];
                if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'*' {
                    name.push((b as char).to_ascii_lowercase());
                    i += 1;
                } else if b == b'.' {
                    name.push_str("\\.");
                    i += 1;
                } else if b == b'\\' {
                    name.push_str("\\\\");
                    i += 1;
                } else if (0x20..=0x7E).contains(&b) {
                    name.push(b as char);
                    i += 1;
                } else if b < 0x20 || b == 0x7F {
                    use std::fmt::Write;
                    let _ = write!(name, "\\{:03}", b);
                    i += 1;
                } else {
                    match std::str::from_utf8(&label_bytes[i..]) {
                        Ok(s) => {
                            if let Some(ch) = s.chars().next() {
                                name.push(ch);
                                i += ch.len_utf8();
                            } else {
                                i += 1;
                            }
                        }
                        Err(e) => {
                            let valid_len = e.valid_up_to();
                            if valid_len > 0 {
                                if let Ok(s) = std::str::from_utf8(&label_bytes[i..i + valid_len]) {
                                    if let Some(ch) = s.chars().next() {
                                        name.push(ch);
                                        i += ch.len_utf8();
                                        continue;
                                    }
                                }
                            }
                            use std::fmt::Write;
                            let _ = write!(name, "\\{:03}", b);
                            i += 1;
                        }
                    }
                }
            }
        }

        if name.len() > 1024 {
            return None; // Protection against excessive presentation string expansion
        }

        pos += len;
    }

    if !terminated {
        return None;
    }
    Some((name, next_pos.unwrap_or(pos)))
}

/// Skips over a DNS name in the buffer starting at `pos` without allocating or decoding.
/// Returns the offset immediately after the name in the stream.
pub fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut count = 0;
    while pos < buf.len() && count < 128 {
        count += 1;
        let len = buf[pos] as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len > 63 || pos + 1 + len > buf.len() {
            return None;
        }
        pos += 1 + len;
    }
    None
}

/// Parses a DNS packet header and question section with zero unnecessary allocations.
/// By default, decodes all RFC 1035 / RFC 2181 8-bit octets.
pub fn parse_dns_query(buf: &[u8]) -> Option<ParsedDnsQuery> {
    parse_dns_query_opts(buf, true)
}

/// Parses a DNS packet header and question section with configurable 8-bit label mode vs strict hostname mode.
pub fn parse_dns_query_opts(buf: &[u8], allow_8bit: bool) -> Option<ParsedDnsQuery> {
    if buf.len() < 12 {
        return None;
    }

    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);

    if qdcount == 0 {
        return Some(ParsedDnsQuery {
            tx_id,
            flags,
            question: None,
            question_bytes_len: 0,
        });
    }

    let (name, pos) = parse_name_with_offset_opts(buf, 12, allow_8bit)?;

    if pos + 4 > buf.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let question_bytes_len = pos + 4 - 12;

    Some(ParsedDnsQuery {
        tx_id,
        flags,
        question: Some(DnsQuestion {
            name,
            qtype,
            qclass,
        }),
        question_bytes_len,
    })
}

/// Copy one question as a self-contained wire name. Compression pointers in the
/// incoming message cannot refer to bytes discarded while building a local reply.
fn copy_reply_question(query: &[u8], output: &mut Vec<u8>) -> bool {
    if query.get(4..6) != Some(&[0, 1]) {
        return false;
    }
    let Some(end) = skip_dns_name(query, 12) else {
        return false;
    };
    let Some(fields) = query.get(end..end + 4) else {
        return false;
    };
    let start = output.len();
    let mut at = 12;
    let mut jumps = 0;
    while let Some(&length) = query.get(at) {
        if length & 0xc0 == 0xc0 {
            let Some(&low) = query.get(at + 1) else { break };
            jumps += 1;
            if jumps > 16 {
                break;
            }
            at = (usize::from(length & 0x3f) << 8) | usize::from(low);
            continue;
        }
        let size = 1 + usize::from(length);
        if length > 63 || output.len() - start + size > 255 {
            break;
        }
        let Some(label) = query.get(at..at + size) else {
            break;
        };
        output.extend_from_slice(label);
        if length == 0 {
            output.extend_from_slice(fields);
            return true;
        }
        at += size;
    }
    output.truncate(start);
    false
}

/// Build a local error or empty answer from the query's ID, opcode, RD, CD and question.
pub fn build_blocked_response(query: &[u8], is_nxdomain: bool) -> Vec<u8> {
    let mut response = vec![0; 12];
    if let Some(id) = query.get(..2) {
        response[..2].copy_from_slice(id);
    }
    let flags = query
        .get(2..4)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let local = 0x8080 | (flags & 0x7910) | if is_nxdomain { 3 } else { 0 };
    response[2..4].copy_from_slice(&local.to_be_bytes());
    if copy_reply_question(query, &mut response) {
        response[5] = 1;
    }
    if has_edns(query) {
        let end = response.len();
        ede_append_new_opt(&mut response, &[]);
        response[end + 3..end + 5]
            .copy_from_slice(&(edns_udp_payload_size(query) as u16).to_be_bytes());
        if dnssec_ok(query) {
            response[end + 7] |= 0x80;
        }
    }
    response
}

/// Builds an empty DNS response with the REFUSED response code.
pub(crate) fn build_refused_response(query_buf: &[u8]) -> Vec<u8> {
    let mut response = build_blocked_response(query_buf, false);
    response[3] = (response[3] & 0xf0) | 5;
    response
}

/// Synthesizes an authoritative NULL IP sinkhole DNS response (0.0.0.0 for A, :: for AAAA, or NODATA).
/// Sets RCODE = 0 (NOERROR), AA = 1 (Authoritative), and TTL = 1s.
/// This prevents operating systems (Windows, macOS, Android, iOS) from falling back to
/// secondary DNS resolvers (e.g. 8.8.8.8) or ISP IPv6 resolvers, and forces immediate local connection refusal.
pub fn build_sinkhole_response(query_buf: &[u8]) -> Vec<u8> {
    if query_buf.len() < 12 {
        return vec![0; 12];
    }
    let parsed = match parse_dns_query(query_buf) {
        Some(p) => p,
        None => return build_blocked_response(query_buf, false),
    };
    let q = match parsed.question {
        Some(ref q) => q,
        None => return build_blocked_response(query_buf, false),
    };

    let q_end = 12 + parsed.question_bytes_len;
    if q_end > query_buf.len() {
        return build_blocked_response(query_buf, false);
    }

    let orig_flags = u16::from_be_bytes([query_buf[2], query_buf[3]]);
    let new_flags = (orig_flags & 0x7910) | 0x8480; // QR=1, AA=1, RA=1, RCODE=0 (NOERROR)

    let is_a = q.qclass == 1 && q.qtype == 1;
    let is_aaaa = q.qclass == 1 && q.qtype == 28;

    let mut resp = Vec::with_capacity(query_buf.len() + 32);
    resp.extend_from_slice(&query_buf[0..2]); // TX_ID
    resp.extend_from_slice(&new_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1

    if is_a || is_aaaa {
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    } else {
        resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0 (NODATA)
    }
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    if !copy_reply_question(query_buf, &mut resp) {
        return build_blocked_response(query_buf, false);
    }

    // Answer Record (pointer 0xC00C -> QNAME at offset 12)
    if is_a {
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60 seconds (Authoritative sinkhole cache stability)
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
        resp.extend_from_slice(&[0, 0, 0, 0]); // 0.0.0.0
    } else if is_aaaa {
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60 seconds (Authoritative sinkhole cache stability)
        resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH = 16
        resp.extend_from_slice(&[0u8; 16]); // :: (Unspecified IPv6)
    }

    resp
}

/// Synthesizes a SERVFAIL (RCODE = 2) response preserving EDNS0 OPT RR.
pub fn build_servfail_response(query_buf: &[u8]) -> Vec<u8> {
    let mut response = build_blocked_response(query_buf, false);
    response[3] = (response[3] & 0xf0) | 2;
    response
}

/// A designation requires the operator's public target, port and trust policy.
pub fn build_ddr_response(query: &[u8]) -> Option<Vec<u8>> {
    let question = parse_dns_query(query)?.question?;
    (question.name == "_dns.resolver.arpa" && matches!(question.qtype, 64 | 65 | 255))
        .then(|| build_blocked_response(query, false))
}

/// Set the DO bit only when requested by the client.
pub fn ensure_edns0_do_bit(query_buf: &[u8]) -> Vec<u8> {
    if query_buf.len() < 12 {
        return query_buf.to_vec();
    }

    let qdcount = u16::from_be_bytes([query_buf[4], query_buf[5]]) as usize;
    let ancount = u16::from_be_bytes([query_buf[6], query_buf[7]]) as usize;
    let nscount = u16::from_be_bytes([query_buf[8], query_buf[9]]) as usize;
    let arcount = u16::from_be_bytes([query_buf[10], query_buf[11]]) as usize;

    let mut pos = 12;

    // Skip question section
    for _ in 0..qdcount {
        pos = match skip_dns_name(query_buf, pos) {
            Some(p) => p + 4,
            None => return query_buf.to_vec(),
        };
        if pos > query_buf.len() {
            return query_buf.to_vec();
        }
    }

    // Skip answer and authority sections
    for _ in 0..(ancount + nscount) {
        pos = match skip_dns_name(query_buf, pos) {
            Some(p) => p,
            None => return query_buf.to_vec(),
        };
        if pos + 10 > query_buf.len() {
            return query_buf.to_vec();
        }
        let rdlen = u16::from_be_bytes([query_buf[pos + 8], query_buf[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > query_buf.len() {
            return query_buf.to_vec();
        }
    }

    // Check existing additional records for an OPT RR (TYPE 41)
    let mut cur_pos = pos;
    for _ in 0..arcount {
        if cur_pos >= query_buf.len() {
            break;
        }
        let (_rr_name, next_p) = match parse_name_with_offset(query_buf, cur_pos) {
            Some(res) => res,
            None => break,
        };
        cur_pos = next_p;
        if cur_pos + 10 > query_buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([query_buf[cur_pos], query_buf[cur_pos + 1]]);
        let rdlen = u16::from_be_bytes([query_buf[cur_pos + 8], query_buf[cur_pos + 9]]) as usize;

        if rtype == 41 {
            // Found existing OPT RR!
            // TTL field starts at cur_pos + 4 (4 bytes: Ext-RCODE, Version, Flags with DO bit, Z)
            // DO bit is bit 0 of flags (in big-endian, high byte at cur_pos + 6)
            let mut modified = query_buf.to_vec();
            modified[cur_pos + 6] |= 0x80; // Set DO bit
            return modified;
        }

        cur_pos += 10 + rdlen;
    }

    // No OPT record found; safely append a standard RFC 6891 EDNS0 OPT RR with DO=1
    let mut modified = query_buf.to_vec();
    let new_arcount = (arcount as u16).saturating_add(1);
    modified[10..12].copy_from_slice(&new_arcount.to_be_bytes());

    // Standard EDNS0 OPT RR:
    // NAME: 0x00 (root)
    // TYPE: 0x0029 (41 = OPT)
    // CLASS: 0x04D0 (1232 bytes UDP payload size per DNS Flag Day)
    // TTL: [0x00, 0x00, 0x80, 0x00] (Ext-RCODE=0, Version=0, DO=1, Z=0)
    // RDLEN: 0x0000 (0 bytes)
    const EDNS0_OPT_DO: [u8; 11] = [
        0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    ];
    modified.extend_from_slice(&EDNS0_OPT_DO);

    modified
}

/// Checks if an IPv4 address is in a private, loopback, link-local, multicast, or reserved range.
pub fn is_rebind_ipv4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 0.0.0.0/8 (Current network / "This host on this network", RFC 1122)
    if octets[0] == 0 {
        return true;
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918 Private LAN)
    if ip.is_private() {
        return true;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT, RFC 6598)
    if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (Loopback / Localhost, RFC 1122)
    if ip.is_loopback() {
        return true;
    }
    // 169.254.0.0/16 (Link-local & AWS/GCP/Azure Cloud Metadata e.g. 169.254.169.254, RFC 3927)
    if ip.is_link_local() {
        return true;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments, RFC 6890)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1, RFC 5737)
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 2 {
        return true;
    }
    // 192.88.99.0/24 (6to4 Relay Anycast, RFC 7526)
    if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
        return true;
    }
    // 198.18.0.0/15 (Network Interconnect Device Benchmark, RFC 2544)
    if octets[0] == 198 && (octets[1] & 0xFE) == 18 {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2, RFC 5737)
    if octets[0] == 198 && octets[1] == 51 && octets[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3, RFC 5737)
    if octets[0] == 203 && octets[1] == 0 && octets[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 (Multicast, RFC 5771)
    if ip.is_multicast() {
        return true;
    }
    // 240.0.0.0/4 (Reserved for future use / Class E, RFC 1112)
    if octets[0] >= 240 {
        return true;
    }
    // 255.255.255.255 (Broadcast, RFC 919)
    if ip.is_broadcast() {
        return true;
    }
    false
}

/// Checks if an IPv6 address is in a private, loopback, link-local, multicast, or reserved range.
pub fn is_rebind_ipv6(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    // ::1 (Loopback, RFC 4291)
    if ip.is_loopback() {
        return true;
    }
    // :: (Unspecified, RFC 4291)
    if ip.is_unspecified() {
        return true;
    }
    // Unique Local (fc00::/7) - RFC 4193
    if (seg[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-Local (fe80::/10) - RFC 4291
    if (seg[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Multicast (ff00::/8) - RFC 4291
    if ip.is_multicast() {
        return true;
    }
    // Discard prefix (100::/64, RFC 6666)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return true;
    }
    // Documentation prefix (2001:db8::/32, RFC 3849)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // Benchmarking (2001:2::/48, RFC 5180)
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
        return true;
    }
    // ORCHIDv2 (2001:10::/28, RFC 7343)
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010 {
        return true;
    }
    // IPv4-mapped IPv6 (::ffff:0:0/96 or ::ffff:0:0:0/96)
    let octets = ip.octets();
    if (octets[0..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff)
        || (octets[0..12] == [0; 12])
    {
        let v4 = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        if is_rebind_ipv4(&v4) {
            return true;
        }
    }
    // NAT64 / Well-Known IPv4-IPv6 Translation Prefix (64:ff9b::/96, RFC 6052)
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        let v4 = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        if is_rebind_ipv4(&v4) {
            return true;
        }
    }
    // NAT64 Local Translation Prefix (64:ff9b:1::/48, RFC 8215)
    seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001
}

/// Checks if a domain is explicitly intended for local / internal private resolution.
pub fn is_rebind_exempt_domain(domain: &str) -> bool {
    let clean = domain.trim_end_matches('.').to_ascii_lowercase();
    clean == "localhost"
        || clean.ends_with(".localhost")
        || clean == "local"
        || clean.ends_with(".local")
        || clean == "lan"
        || clean.ends_with(".lan")
        || clean == "home"
        || clean.ends_with(".home")
        || clean == "home.arpa"
        || clean.ends_with(".home.arpa")
        || clean == "internal"
        || clean.ends_with(".internal")
        || clean == "intranet"
        || clean.ends_with(".intranet")
        || clean == "priv"
        || clean.ends_with(".priv")
        || clean == "corp"
        || clean.ends_with(".corp")
}

/// Inspects the Answer section of a DNS response packet for DNS rebinding threats.
/// Returns Some(IpAddr) if an answer record points to a private, loopback, or link-local address.
pub fn extract_rebind_ip(buf: &[u8]) -> Option<IpAddr> {
    if buf.len() < 12 {
        return None;
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    // Skip Question records
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos += 4; // QTYPE + QCLASS
        if pos > buf.len() {
            return None;
        }
    }

    // Inspect Answer records
    for _ in 0..ancount {
        if pos >= buf.len() {
            break;
        }
        // Skip NAME
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > buf.len() {
            break;
        }

        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }

        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            if is_rebind_ipv4(&ip) {
                return Some(IpAddr::V4(ip));
            }
        } else if rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[pos..pos + 16]);
            let ip = Ipv6Addr::from(octets);
            if is_rebind_ipv6(&ip) {
                return Some(IpAddr::V6(ip));
            }
        }
        pos += rdlen;
    }

    None
}

/// Converts a DNS Query Type (u16) to its standard mnemonic representation.
pub fn qtype_to_str(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        257 => "CAA",
        _ => "OTHER",
    }
}

/// Converts a DNS Response Code (u16) to its standard RFC name.
#[allow(dead_code)]
pub fn rcode_to_str(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "UNKNOWN",
    }
}

// ── RFC 8914 Extended DNS Errors (EDE) ────────────────────────────────────────

/// Appends an RFC 8914 Extended DNS Error (EDE) EDNS0 option to a DNS wire response.
/// If an OPT RR exists, the EDE option is appended to its RDATA.
/// If no OPT RR exists, a minimal one is created containing only the EDE option.
/// EDE option layout: OPTION-CODE=15(2B) + OPTION-LENGTH(2B) + INFO-CODE(2B) + EXTRA-TEXT
pub fn append_ede_to_response(wire: &mut Vec<u8>, ede_code: u16, extra_text: &str) {
    if wire.len() < 12 {
        return;
    }
    if wire.len() > usize::from(u16::MAX) - 17 - extra_text.len().min(256) {
        return;
    }
    let raw_text = extra_text.as_bytes();
    let text_bytes = if raw_text.len() > 256 {
        &raw_text[..256]
    } else {
        raw_text
    };
    let opt_data_len = 2u16 + text_bytes.len() as u16;
    let mut ede_option: Vec<u8> = Vec::with_capacity(4 + text_bytes.len());
    ede_option.extend_from_slice(&15u16.to_be_bytes()); // OPTION-CODE = 15
    ede_option.extend_from_slice(&opt_data_len.to_be_bytes()); // OPTION-LENGTH
    ede_option.extend_from_slice(&ede_code.to_be_bytes()); // INFO-CODE
    ede_option.extend_from_slice(text_bytes); // EXTRA-TEXT

    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        match skip_dns_name(wire, pos) {
            Some(p) => {
                pos = p + 4;
            }
            None => {
                ede_append_new_opt(wire, &ede_option);
                return;
            }
        }
        if pos > wire.len() {
            ede_append_new_opt(wire, &ede_option);
            return;
        }
    }
    for _ in 0..(ancount + nscount) {
        match skip_dns_name(wire, pos) {
            Some(p) => {
                pos = p;
            }
            None => {
                ede_append_new_opt(wire, &ede_option);
                return;
            }
        }
        if pos + 10 > wire.len() {
            ede_append_new_opt(wire, &ede_option);
            return;
        }
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > wire.len() {
            ede_append_new_opt(wire, &ede_option);
            return;
        }
    }

    let mut ar_pos = pos;
    for _ in 0..arcount {
        if ar_pos >= wire.len() {
            break;
        }
        let name_end = match skip_dns_name(wire, ar_pos) {
            Some(p) => p,
            None => break,
        };
        if name_end + 10 > wire.len() {
            break;
        }
        let rtype = u16::from_be_bytes([wire[name_end], wire[name_end + 1]]);
        let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
        let rdata_end = name_end + 10 + rdlen;
        if rtype == 41 {
            if rdata_end > wire.len() {
                return;
            }
            let new_rdlen = rdlen.saturating_add(ede_option.len());
            if new_rdlen > 65535 {
                return;
            }
            wire[name_end + 8..name_end + 10].copy_from_slice(&(new_rdlen as u16).to_be_bytes());
            wire.splice(rdata_end..rdata_end, ede_option);
            return;
        }
        ar_pos = rdata_end;
        if ar_pos > wire.len() {
            break;
        }
    }

    ede_append_new_opt(wire, &ede_option);
}

fn ede_append_new_opt(wire: &mut Vec<u8>, ede_option: &[u8]) {
    if wire.len() < 12 {
        return;
    }
    let arcount = u16::from_be_bytes([wire[10], wire[11]]);
    wire[10..12].copy_from_slice(&arcount.saturating_add(1).to_be_bytes());
    let rdlen = ede_option.len() as u16;
    wire.push(0x00); // NAME = root
    wire.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT (41)
    wire.extend_from_slice(&1232u16.to_be_bytes()); // Advertised local UDP payload size
    wire.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // TTL = ext-rcode=0, ver=0
    wire.extend_from_slice(&rdlen.to_be_bytes()); // RDLEN
    wire.extend_from_slice(ede_option);
}

/// Returns true if the DNS packet contains an RFC 6891 EDNS0 OPT RR (TYPE 41) in the Additional section.
fn edns_opt_offset(wire: &[u8]) -> Option<usize> {
    if wire.len() < 12 {
        return None;
    }
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;
    if arcount == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(wire, pos)? + 4;
        if pos > wire.len() {
            return None;
        }
    }

    for _ in 0..(ancount + nscount) {
        let name_end = skip_dns_name(wire, pos)?;
        if name_end + 10 > wire.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
        pos = name_end + 10 + rdlen;
        if pos > wire.len() {
            return None;
        }
    }

    for _ in 0..arcount {
        if pos >= wire.len() {
            break;
        }
        let name_end = skip_dns_name(wire, pos)?;
        if name_end + 10 > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[name_end], wire[name_end + 1]]);
        if rtype == 41 {
            return Some(name_end);
        }
        let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
        pos = name_end + 10 + rdlen;
        if pos > wire.len() {
            return None;
        }
    }
    None
}

/// Maximum UDP response size accepted by this client and supported by this server.
pub fn edns_udp_payload_size(wire: &[u8]) -> usize {
    edns_opt_offset(wire).map_or(512, |i| {
        usize::from(u16::from_be_bytes([wire[i + 2], wire[i + 3]])).clamp(512, 1232)
    })
}

/// Replace hop-specific COOKIE options with equal-length EDNS padding. Keeping offsets
/// stable preserves any subsequent compressed record names.
pub(crate) fn clear_cookie_options(wire: &mut [u8]) {
    let Some(i) = edns_opt_offset(wire) else {
        return;
    };
    let mut pos = i + 10;
    let end = pos + usize::from(u16::from_be_bytes([wire[i + 8], wire[i + 9]]));
    if end > wire.len() {
        return;
    }
    while pos + 4 <= end {
        let next = pos + 4 + usize::from(u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]));
        if next > end {
            return;
        }
        if wire[pos..pos + 2] == COOKIE_OPTION_CODE.to_be_bytes() {
            wire[pos..pos + 2].copy_from_slice(&12u16.to_be_bytes());
            wire[pos + 4..next].fill(0);
        }
        pos = next;
    }
}

/// Create a minimal BADCOOKIE (extended RCODE 23) reply. The caller adds the new cookie.
pub(crate) fn cookie_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut response = query.get(..12).unwrap_or(&[0; 12]).to_vec();
    response[2] = 0x80 | (response[2] & 1);
    response[3] = 0x80 | (rcode & 0x0f);
    response[4..12].fill(0);
    if copy_reply_question(query, &mut response) {
        response[5] = 1;
    }
    let start = response.len();
    ede_append_new_opt(&mut response, &[]);
    response[start + 5] = rcode >> 4;
    response
}

pub(crate) fn dnssec_ok(wire: &[u8]) -> bool {
    edns_opt_offset(wire).is_some_and(|i| wire[i + 6] & 0x80 != 0)
}

pub fn has_edns(wire: &[u8]) -> bool {
    edns_opt_offset(wire).is_some()
}

/// Cache only ordinary recursive questions. Keep EDNS shape and AD requests
/// separate because their wire replies can legitimately differ.
pub(crate) fn recursive_cache_profile(
    wire: &[u8],
    question: &DnsQuestion,
    flags: u16,
) -> Option<u32> {
    if wire.len() < 12
        || question.qclass != 1
        || !matches!(flags, 0x0100 | 0x0120)
        || wire[4..10] != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let qend = skip_dns_name(wire, 12)? + 4;
    let udp_size = match wire[10..12] {
        [0, 0] if qend == wire.len() => 0,
        [0, 1] => {
            let opt = wire.get(qend..)?;
            if opt.len() != 11 || opt[..3] != [0, 0, 41] || opt[5..] != [0; 6] {
                return None;
            }
            let size = u16::from_be_bytes([opt[3], opt[4]]);
            if !matches!(size, 512 | 1232 | 4096) {
                return None;
            }
            u32::from(size)
        }
        _ => return None,
    };
    Some(udp_size | (u32::from(flags & 0x20) << 16))
}

pub fn can_share_recursive_cache(wire: &[u8], question: &DnsQuestion, flags: u16) -> bool {
    recursive_cache_profile(wire, question, flags).is_some()
}

/// Copy a single-question recursive request while removing hop-specific EDNS data.
/// Substitute equal-sized padding so additional records can retain compression offsets.
pub(crate) fn prepare_forwarded_query(query: &[u8]) -> Option<Vec<u8>> {
    let header = query.get(..12)?;
    if header[2] & 0xf8 != 0 || header[4..10] != [0, 1, 0, 0, 0, 0] {
        return None;
    }
    let mut offset = skip_dns_name(query, 12)? + 4;
    let mut opt_seen = false;
    let mut wire = query.to_vec();
    for _ in 0..u16::from_be_bytes([header[10], header[11]]) {
        let end = skip_dns_name(query, offset)?;
        let rr = query.get(end..end + 10)?;
        let start = end + 10;
        offset = start + usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let rdata = query.get(start..offset)?;
        if rr[..2] != [0, 41] {
            continue;
        }
        if opt_seen {
            return None;
        }
        opt_seen = true;
        let mut at = 0;
        while at < rdata.len() {
            let option = rdata.get(at..at + 4)?;
            let next = at + 4 + usize::from(u16::from_be_bytes([option[2], option[3]]));
            rdata.get(at..next)?;
            if matches!(
                u16::from_be_bytes([option[0], option[1]]),
                ECS_OPTION_CODE | COOKIE_OPTION_CODE
            ) {
                wire[start + at..start + at + 2].copy_from_slice(&12u16.to_be_bytes());
                wire[start + at + 4..start + next].fill(0);
            }
            at = next;
        }
    }
    (offset == query.len()).then_some(wire)
}

/// Correlate every upstream reply before accepting it, including probes and prefetch.
pub(crate) fn response_matches_query(query: &[u8], reply: &[u8]) -> bool {
    if query.len() < 12
        || reply.len() < 12
        || query[..2] != reply[..2]
        || reply[2] & 0x80 == 0
        || query[2] & 0x78 != reply[2] & 0x78
        || query[4..6] != [0, 1]
        || reply[4..6] != [0, 1]
    {
        return false;
    }
    let Some(q) = parse_dns_query(query).and_then(|p| p.question) else {
        return false;
    };
    let Some(r) = parse_dns_query(reply).and_then(|p| p.question) else {
        return false;
    };
    if q.name != r.name || q.qtype != r.qtype || q.qclass != r.qclass {
        return false;
    }
    let Some(mut offset) = skip_dns_name(reply, 12).map(|n| n + 4) else {
        return false;
    };
    let count: usize = reply[6..12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&bytes| usize::from(u16::from_be_bytes(bytes)))
        .sum();
    for _ in 0..count {
        let Some(name_end) = skip_dns_name(reply, offset) else {
            return false;
        };
        let Some(header) = reply.get(name_end..name_end + 10) else {
            return false;
        };
        offset = name_end + 10 + usize::from(u16::from_be_bytes([header[8], header[9]]));
        if offset > reply.len() {
            return false;
        }
    }
    offset == reply.len()
}

/// Appends Extended DNS Error (RFC 8914) to response wire ONLY if the client query included an EDNS0 OPT RR (RFC 6891 §6.1.1).
pub fn append_ede_if_edns(wire: &mut Vec<u8>, query_wire: &[u8], ede_code: u16, extra_text: &str) {
    if has_edns(query_wire) {
        append_ede_to_response(wire, ede_code, extra_text);
    }
}

// ── DNS 0x20 Case Randomization (draft-vixie-dnsext-dns0x20) ─────────────────

/// Randomizes ASCII letter casing in the outbound QNAME using a per-query LCG PRNG
/// seeded from the transaction ID. Hardens against cache poisoning — spoofed answers
/// that fail to echo the exact casing are trivially detectable.
/// Reference: draft-vixie-dnsext-dns0x20-00
#[allow(dead_code)]
pub fn apply_dns0x20_randomization(wire: &[u8]) -> Vec<u8> {
    if wire.len() < 12 {
        return wire.to_vec();
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    if qdcount == 0 {
        return wire.to_vec();
    }
    let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
    let mut out = wire.to_vec();
    let mut pos = 12;
    let mut rng = (tx_id as u64)
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    loop {
        if pos >= out.len() {
            break;
        }
        let len = out[pos] as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            break;
        }
        if len > 63 || pos + 1 + len > out.len() {
            break;
        }
        pos += 1;
        for i in 0..len {
            let b = out[pos + i];
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let flip = (rng >> 33) & 1;
            if b.is_ascii_alphabetic() && flip == 1 {
                out[pos + i] = b ^ 0x20;
            }
        }
        pos += len;
        if pos >= out.len() {
            break;
        }
    }
    out
}

// ── RFC 8482 ANY Query Minimal Answer ─────────────────────────────────────────

/// RFC 8482: Synthesizes a minimal HINFO record for QTYPE=ANY (255) queries
/// to prevent DNS amplification attacks. Returns None for non-ANY queries.
pub fn build_any_minimal_response(query_buf: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_dns_query(query_buf)?;
    let q = parsed.question.as_ref()?;
    if q.qtype != 255 || q.qclass != 1 {
        return None;
    }
    let mut resp = Vec::with_capacity(query_buf.len() + 32);
    resp.extend_from_slice(&query_buf[0..2]);
    let orig_flags = u16::from_be_bytes([query_buf[2], query_buf[3]]);
    let flags = (orig_flags & 0x0110) | 0x8080; // QR=1, RD=copy, RA=1, NOERROR
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    let q_end = 12 + parsed.question_bytes_len;
    if q_end > query_buf.len() {
        return None;
    }
    if !copy_reply_question(query_buf, &mut resp) {
        return None;
    }
    resp.extend_from_slice(&[0xC0, 0x0C]); // Pointer to QNAME at offset 12
    resp.extend_from_slice(&13u16.to_be_bytes()); // TYPE = HINFO (13)
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    resp.extend_from_slice(&3600u32.to_be_bytes()); // TTL = 3600
    let cpu = b"RFC8482";
    let rdlen = (1 + cpu.len() + 1) as u16;
    resp.extend_from_slice(&rdlen.to_be_bytes());
    resp.push(cpu.len() as u8);
    resp.extend_from_slice(cpu);
    resp.push(0u8); // OS length = 0
    Some(resp)
}

/// Truncates a DNS wire response to fit within max_bytes preserving clean record boundaries (RFC 1035 / RFC 6891).
/// Sets the TC (Truncated) bit in the header without cutting arbitrary bytes inside RDATA.
pub fn truncate_response_properly(wire: &[u8], max_bytes: usize) -> Vec<u8> {
    if wire.len() <= max_bytes || wire.len() < 12 {
        return wire.to_vec();
    }

    // Truncate at an RRset boundary. Returning the question with TC is enough
    // to retry over TCP and cannot leave a partial RRset or dangling authority.
    let mut out = wire[..12].to_vec();
    out[2] |= 0x02;
    out[4..12].fill(0);
    if wire[4..6] == [0, 1]
        && let Some(end) = skip_dns_name(wire, 12).and_then(|end| end.checked_add(4))
        && end <= wire.len()
        && end <= max_bytes
    {
        out[5] = 1;
        out.extend_from_slice(&wire[12..end]);
    }
    if let Some(opt) = edns_opt_offset(wire)
        && out.len() + 11 <= max_bytes
    {
        let start = out.len();
        ede_append_new_opt(&mut out, &[]);
        out[start + 5..start + 9].copy_from_slice(&wire[opt + 4..opt + 8]);
        if let Some((client, Some(server))) = parse_dns_cookie(wire)
            && out.len() + 4 + client.len() + server.len() <= max_bytes
        {
            append_cookie_to_response(&mut out, &client, &server);
        }
    }
    out
}

// ── RFC 7871 EDNS0 Client Subnet (ECS) Privacy Scrubbing ────────────────────

/// RFC 7871: EDNS0 Client Subnet option code.
const ECS_OPTION_CODE: u16 = 8;

/// RFC 7871 ECS Privacy Mode:
/// - Strip: completely removes ECS option from EDNS0 OPT RR
/// - Anonymize: truncates client subnet to /16 (IPv4) or /48 (IPv6)
/// - Passthrough: returns the wire unchanged
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum EcsMode {
    Strip,
    Anonymize,
    Passthrough,
}

/// Processes EDNS0 Client Subnet options in an outbound DNS query.
/// In Strip mode: removes the ECS option entirely from the OPT RR RDATA.
/// In Anonymize mode: truncates the prefix length to /16 (IPv4) or /48 (IPv6).
/// In Passthrough mode: returns the wire unchanged.
pub fn process_ecs_option(wire: &[u8], mode: EcsMode) -> Vec<u8> {
    if mode == EcsMode::Passthrough {
        return wire.to_vec();
    }
    if wire.len() < 12 {
        return wire.to_vec();
    }

    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    let mut pos = 12;
    // Skip question
    for _ in 0..qdcount {
        pos = match skip_dns_name(wire, pos) {
            Some(p) => p + 4,
            None => return wire.to_vec(),
        };
        if pos > wire.len() {
            return wire.to_vec();
        }
    }
    // Skip answer + authority
    for _ in 0..(ancount + nscount) {
        pos = match skip_dns_name(wire, pos) {
            Some(p) => p,
            None => return wire.to_vec(),
        };
        if pos + 10 > wire.len() {
            return wire.to_vec();
        }
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10 + rdlen;
    }

    // Walk additional section
    let mut out = wire.to_vec();
    let mut ar_pos = pos;
    for _ in 0..arcount {
        if ar_pos >= out.len() {
            break;
        }
        let name_end = match skip_dns_name(&out, ar_pos) {
            Some(p) => p,
            None => break,
        };
        if name_end + 10 > out.len() {
            break;
        }
        let rtype = u16::from_be_bytes([out[name_end], out[name_end + 1]]);
        let rdlen = u16::from_be_bytes([out[name_end + 8], out[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        let rdata_end = rdata_start + rdlen;

        if rtype == 41 && rdata_end <= out.len() {
            // Found OPT RR - process its RDATA options
            match mode {
                EcsMode::Strip => {
                    // Remove ECS option(s) from RDATA, rebuild RDATA without ECS
                    let new_rdata = strip_ecs_from_rdata(&out[rdata_start..rdata_end]);
                    let new_rdlen = new_rdata.len();
                    // Replace RDATA
                    let mut new_out = Vec::with_capacity(out.len());
                    new_out.extend_from_slice(&out[..rdata_start]);
                    new_out.extend_from_slice(&new_rdata);
                    new_out.extend_from_slice(&out[rdata_end..]);
                    // Update RDLEN at name_end+8
                    new_out[name_end + 8..name_end + 10]
                        .copy_from_slice(&(new_rdlen as u16).to_be_bytes());
                    return new_out;
                }
                EcsMode::Anonymize => {
                    // Truncate ECS prefix length
                    anonymize_ecs_in_rdata(&mut out[rdata_start..rdata_end]);
                    return out;
                }
                EcsMode::Passthrough => unreachable!(),
            }
        }
        ar_pos = rdata_end;
        if ar_pos > out.len() {
            break;
        }
    }
    out
}

fn strip_ecs_from_rdata(rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rdata.len());
    let mut pos = 0;
    while pos + 4 <= rdata.len() {
        let opt_code = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let opt_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        let opt_end = pos + 4 + opt_len;
        if opt_end > rdata.len() {
            break;
        }
        if opt_code != ECS_OPTION_CODE {
            out.extend_from_slice(&rdata[pos..opt_end]);
        }
        // Skip ECS option
        pos = opt_end;
    }
    out
}

fn anonymize_ecs_in_rdata(rdata: &mut [u8]) {
    let mut pos = 0;
    while pos + 4 <= rdata.len() {
        let opt_code = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let opt_len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        let opt_end = pos + 4 + opt_len;
        if opt_end > rdata.len() {
            break;
        }
        if opt_code == ECS_OPTION_CODE && opt_len >= 4 {
            // ECS RDATA: FAMILY(2) + SOURCE PREFIX-LEN(1) + SCOPE PREFIX-LEN(1) + ADDRESS
            let family = u16::from_be_bytes([rdata[pos + 4], rdata[pos + 5]]);
            let max_prefix = if family == 1 { 16u8 } else { 48u8 }; // IPv4=/16, IPv6=/48
            if rdata[pos + 6] > max_prefix {
                rdata[pos + 6] = max_prefix;
                // Zero out address bits beyond the prefix
                let addr_start = pos + 8;
                let prefix_bytes = (max_prefix as usize).div_ceil(8);
                let addr_end = opt_end.min(addr_start + if family == 1 { 4 } else { 16 });
                if addr_start + prefix_bytes < addr_end {
                    for b in &mut rdata[addr_start + prefix_bytes..addr_end] {
                        *b = 0;
                    }
                }
            }
        }
        pos = opt_end;
    }
}

// ── RFC 7873 / RFC 8162 DNS Server Cookies Engine ───────────────────────────

/// RFC 7873: EDNS0 COOKIE option code.
pub const COOKIE_OPTION_CODE: u16 = 10;

/// Parses client and optional server cookies from an EDNS0 OPT RR in a DNS query wire packet.
/// Returns (client_cookie_8_bytes, Option<server_cookie_8_to_32_bytes>) if COOKIE option is present.
pub fn parse_dns_cookie(wire: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let cookie = checked_dns_cookie(wire).ok()??;
    Some((
        cookie[..8].to_vec(),
        cookie
            .get(8..)
            .filter(|v| !v.is_empty())
            .map(<[u8]>::to_vec),
    ))
}

pub(crate) fn edns_option(wire: &[u8], code: u16) -> Result<Option<&[u8]>, &'static str> {
    let Some(opt) = edns_opt_offset(wire) else {
        return Ok(None);
    };
    let rdlen = usize::from(u16::from_be_bytes([wire[opt + 8], wire[opt + 9]]));
    let mut options = wire
        .get(opt + 10..opt + 10 + rdlen)
        .ok_or("invalid OPT record length")?;
    while !options.is_empty() {
        let header = options.get(..4).ok_or("incomplete EDNS option")?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let data = options
            .get(4..4 + length)
            .ok_or("invalid EDNS option length")?;
        if u16::from_be_bytes([header[0], header[1]]) == code {
            return Ok(Some(data));
        }
        options = &options[4 + length..];
    }
    Ok(None)
}

pub(crate) fn checked_dns_cookie(wire: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    let cookie = edns_option(wire, COOKIE_OPTION_CODE)?;
    if cookie.is_some_and(|v| !matches!(v.len(), 8 | 16..=40)) {
        return Err("invalid DNS COOKIE length");
    }
    Ok(cookie)
}

/// Generates an RFC 7873 / RFC 8162 standard 16-byte server cookie:
/// Version (1B: 0x01) + Reserved (3B: 0x000000) + Timestamp (4B) + Truncated HMAC-SHA256 (8B).
pub fn generate_server_cookie(
    secret: &[u8],
    client_ip: std::net::IpAddr,
    client_cookie: &[u8],
    timestamp: u32,
) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut msg = Vec::with_capacity(36);
    let client_ip = client_ip.to_canonical();
    match client_ip {
        std::net::IpAddr::V4(v4) => msg.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(v6) => msg.extend_from_slice(&v6.octets()),
    }
    msg.extend_from_slice(client_cookie);
    msg.push(0x01); // Version 1
    msg.extend_from_slice(&[0x00, 0x00, 0x00]); // Reserved
    msg.extend_from_slice(&timestamp.to_be_bytes());

    let tag = ring::hmac::sign(&key, &msg);
    let hmac_8b = &tag.as_ref()[..8];

    let mut server_cookie = Vec::with_capacity(16);
    server_cookie.push(0x01);
    server_cookie.extend_from_slice(&[0x00, 0x00, 0x00]);
    server_cookie.extend_from_slice(&timestamp.to_be_bytes());
    server_cookie.extend_from_slice(hmac_8b);
    server_cookie
}

/// Verifies an incoming server cookie against client IP, client cookie, and timestamp.
/// Accepts valid server cookies within a 3600-second window.
#[allow(dead_code)]
pub fn verify_server_cookie(
    secret: &[u8],
    client_ip: std::net::IpAddr,
    client_cookie: &[u8],
    server_cookie: &[u8],
    now_unix: u32,
) -> bool {
    let client_ip = client_ip.to_canonical();
    if server_cookie.len() != 16 || server_cookie[0] != 0x01 || client_cookie.len() != 8 {
        return false;
    }
    let cookie_time = u32::from_be_bytes([
        server_cookie[4],
        server_cookie[5],
        server_cookie[6],
        server_cookie[7],
    ]);
    if now_unix.abs_diff(cookie_time) > 3600 {
        return false;
    }
    let expected = generate_server_cookie(secret, client_ip, client_cookie, cookie_time);
    if expected.len() != server_cookie.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(server_cookie.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Appends or updates the EDNS0 COOKIE option in a response wire packet.
pub fn append_cookie_to_response(wire: &mut Vec<u8>, client_cookie: &[u8], server_cookie: &[u8]) {
    if wire.len() < 12 || client_cookie.is_empty() || server_cookie.is_empty() {
        return;
    }
    let opt_len = (client_cookie.len() + server_cookie.len()) as u16;
    let mut cookie_opt = Vec::with_capacity(4 + opt_len as usize);
    cookie_opt.extend_from_slice(&COOKIE_OPTION_CODE.to_be_bytes());
    cookie_opt.extend_from_slice(&opt_len.to_be_bytes());
    cookie_opt.extend_from_slice(client_cookie);
    cookie_opt.extend_from_slice(server_cookie);

    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        match skip_dns_name(wire, pos) {
            Some(p) => {
                pos = p + 4;
            }
            None => {
                ede_append_new_opt(wire, &cookie_opt);
                return;
            }
        }
        if pos > wire.len() {
            ede_append_new_opt(wire, &cookie_opt);
            return;
        }
    }
    for _ in 0..(ancount + nscount) {
        match skip_dns_name(wire, pos) {
            Some(p) => {
                pos = p;
            }
            None => {
                ede_append_new_opt(wire, &cookie_opt);
                return;
            }
        }
        if pos + 10 > wire.len() {
            ede_append_new_opt(wire, &cookie_opt);
            return;
        }
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > wire.len() {
            ede_append_new_opt(wire, &cookie_opt);
            return;
        }
    }

    let mut ar_pos = pos;
    for _ in 0..arcount {
        if ar_pos >= wire.len() {
            break;
        }
        let name_end = match skip_dns_name(wire, ar_pos) {
            Some(p) => p,
            None => break,
        };
        if name_end + 10 > wire.len() {
            break;
        }
        let rtype = u16::from_be_bytes([wire[name_end], wire[name_end + 1]]);
        let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
        let rdata_end = name_end + 10 + rdlen;
        if rtype == 41 {
            if rdata_end > wire.len() {
                return;
            }
            let new_rdlen = rdlen.saturating_add(cookie_opt.len());
            if new_rdlen > 65535 {
                return;
            }
            wire[name_end + 8..name_end + 10].copy_from_slice(&(new_rdlen as u16).to_be_bytes());
            wire.splice(rdata_end..rdata_end, cookie_opt);
            return;
        }
        ar_pos = rdata_end;
        if ar_pos > wire.len() {
            break;
        }
    }

    ede_append_new_opt(wire, &cookie_opt);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_dns_query() {
        // Simple A query for "example.com" with TXID 0x1234
        let query = [
            0x12, 0x34, // TXID
            0x01, 0x00, // Flags (Standard query, RD=1)
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x00, // ARCOUNT
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
            0x00, // Terminating zero
            0x00, 0x01, // QTYPE = A (1)
            0x00, 0x01, // QCLASS = IN (1)
        ];

        let parsed = parse_dns_query(&query).expect("valid query");
        assert_eq!(parsed.tx_id, 0x1234);
        let q = parsed.question.expect("question exists");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
    }

    #[test]
    fn test_build_sinkhole_response_a_and_aaaa() {
        let query_a = [
            0xAB, 0xCD, // TXID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, b'f', b'a', b'c', b'e', b'b', b'o', b'o',
            b'k', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, // A
            0x00, 0x01, // IN
        ];

        let sinkhole_a = build_sinkhole_response(&query_a);
        assert_eq!(&sinkhole_a[0..2], &[0xAB, 0xCD]); // TXID matches
        let flags = u16::from_be_bytes([sinkhole_a[2], sinkhole_a[3]]);
        assert_eq!(flags & 0x000F, 0); // RCODE = 0 (NOERROR)
        assert_eq!(u16::from_be_bytes([sinkhole_a[6], sinkhole_a[7]]), 1); // ANCOUNT = 1
        // Verify RDATA is 0.0.0.0
        let len = sinkhole_a.len();
        assert_eq!(&sinkhole_a[len - 4..len], &[0, 0, 0, 0]);

        // AAAA Query
        let mut query_aaaa = query_a.to_vec();
        let qlen = query_aaaa.len();
        query_aaaa[qlen - 4..qlen - 2].copy_from_slice(&28u16.to_be_bytes()); // QTYPE = AAAA
        let sinkhole_aaaa = build_sinkhole_response(&query_aaaa);
        assert_eq!(u16::from_be_bytes([sinkhole_aaaa[6], sinkhole_aaaa[7]]), 1); // ANCOUNT = 1
        let aaaa_len = sinkhole_aaaa.len();
        assert_eq!(&sinkhole_aaaa[aaaa_len - 16..aaaa_len], &[0u8; 16]); // ::
    }

    #[test]
    fn synthetic_answers_preserve_question_octets_and_detach_compression() {
        let name = [4, b' ', b'A', 0xff, b' ', 0];
        let mut plain = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        plain.extend_from_slice(&name);
        plain.extend_from_slice(&[0, 1, 0, 1]);
        let mut compressed = plain[..12].to_vec();
        compressed.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1]);
        compressed.extend_from_slice(&name);
        for input in [plain.as_slice(), compressed.as_slice()] {
            let refused = build_refused_response(input);
            assert_eq!(refused[12..], plain[12..]);
            let sink = build_sinkhole_response(input);
            assert_eq!(sink[12..plain.len()], plain[12..]);
        }
    }

    #[test]
    fn test_build_blocked_response_nxdomain() {
        let query = [0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let resp = build_blocked_response(&query, true);
        assert_eq!(resp[0..2], [0xAB, 0xCD]); // Match TXID
        assert_eq!(resp[3] & 0x0F, 3); // RCODE = NXDOMAIN
    }

    #[test]
    fn test_build_blocked_response_edns0_preserved() {
        let query = [
            0x12, 0x34, 0x01, 0x00, // TXID, Flags (RD=1)
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x01, // ARCOUNT = 1
            0x03, b'f', b'o', b'o', 0x00, // "foo."
            0x00, 0x01, 0x00, 0x01, // A IN
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // OPT RR
        ];
        let resp = build_blocked_response(&query, true);
        assert_eq!(resp.len(), query.len());
        assert_eq!(resp[0..2], [0x12, 0x34]);
        assert_eq!(resp[3] & 0x0F, 3); // NXDOMAIN
        assert_eq!(resp[6..8], [0x00, 0x00]); // ANCOUNT = 0
        assert_eq!(resp[10..12], [0x00, 0x01]); // ARCOUNT preserved = 1!
        let opt = &resp[resp.len() - 11..];
        assert_eq!(&opt[..3], &[0, 0, 41]);
        assert_eq!(u16::from_be_bytes([opt[3], opt[4]]), 1232);
        assert_eq!(&opt[5..], &[0; 6]);
    }

    #[test]
    fn test_ensure_edns0_do_bit_appends_when_missing() {
        let plain_query = [
            0x12, 0x34, 0x01, 0x00, // TXID, Flags
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, // ANCOUNT = 0
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00, // ARCOUNT = 0
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, 0x00, 0x01, // A IN
        ];
        let with_do = ensure_edns0_do_bit(&plain_query);
        assert_eq!(with_do.len(), plain_query.len() + 11);
        assert_eq!(with_do[10..12], [0x00, 0x01]); // ARCOUNT = 1
        // Check OPT record: root name 0, type 41, DO bit set (0x80)
        let opt_slice = &with_do[plain_query.len()..];
        assert_eq!(opt_slice[0], 0x00); // Root name
        assert_eq!(&opt_slice[1..3], &[0x00, 0x29]); // Type OPT (41)
        assert_eq!(&opt_slice[3..5], &[0x04, 0xD0]); // UDP size 1232
        assert_eq!(opt_slice[7], 0x80); // DO bit = 1
    }

    #[test]
    fn test_ensure_edns0_do_bit_sets_flag_when_existing() {
        let existing_opt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, // ARCOUNT = 1
            0x03, b'f', b'o', b'o', 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x29, 0x10, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DO = 0
        ];
        let with_do = ensure_edns0_do_bit(&existing_opt);
        assert_eq!(with_do.len(), existing_opt.len());
        assert_eq!(with_do[10..12], [0x00, 0x01]); // ARCOUNT remains 1
        let opt_idx = existing_opt.len() - 11;
        assert_eq!(with_do[opt_idx + 7], 0x80); // DO bit set!
    }

    #[test]
    fn test_extract_rebind_ip_detects_private_and_loopback() {
        // DNS response packet with 1 question and 1 answer pointing to 127.0.0.1
        let mut resp = vec![
            0x12, 0x34, // ID
            0x81, 0x80, // Flags (QR=1, RD=1, RA=1)
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00, // NSCOUNT, ARCOUNT
            // Question: "rebind.evil"
            0x06, b'r', b'e', b'b', b'i', b'n', b'd', 0x04, b'e', b'v', b'i', b'l', 0x00, 0x00,
            0x01, 0x00, 0x01, // A IN
            // Answer: compression pointer 0xc00c
            0xc0, 0x0c, 0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x00, 0x3c, // TTL = 60
            0x00, 0x04, // RDLENGTH = 4
            127, 0, 0, 1, // RDATA = 127.0.0.1
        ];

        let detected = extract_rebind_ip(&resp);
        assert_eq!(detected, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));

        // Change answer to 192.168.1.1 (RFC 1918)
        let last_idx = resp.len() - 4;
        resp[last_idx..].copy_from_slice(&[192, 168, 1, 1]);
        assert_eq!(
            extract_rebind_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );

        // Change answer to 169.254.169.254 (Cloud metadata)
        resp[last_idx..].copy_from_slice(&[169, 254, 169, 254]);
        assert_eq!(
            extract_rebind_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
        );

        // Change answer to CGNAT 100.64.0.1
        resp[last_idx..].copy_from_slice(&[100, 64, 0, 1]);
        assert_eq!(
            extract_rebind_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        );

        // Change answer to Multicast 224.0.0.251
        resp[last_idx..].copy_from_slice(&[224, 0, 0, 251]);
        assert_eq!(
            extract_rebind_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)))
        );

        // Change answer to Reserved 240.0.0.1
        resp[last_idx..].copy_from_slice(&[240, 0, 0, 1]);
        assert_eq!(
            extract_rebind_ip(&resp),
            Some(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)))
        );

        // Change answer to public IP 8.8.8.8 -> Should NOT be detected
        resp[last_idx..].copy_from_slice(&[8, 8, 8, 8]);
        assert_eq!(extract_rebind_ip(&resp), None);

        // Test IPv6 Rebinding helpers
        assert!(is_rebind_ipv6(&"fe80::1".parse().unwrap()));
        assert!(is_rebind_ipv6(&"fc00::1".parse().unwrap()));
        assert!(is_rebind_ipv6(&"::1".parse().unwrap()));
        assert!(is_rebind_ipv6(&"::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_rebind_ipv6(&"::ffff:192.168.1.1".parse().unwrap()));
        assert!(is_rebind_ipv6(&"64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(!is_rebind_ipv6(&"2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn test_build_query_wire_and_parse_doh_json() {
        let wire = build_query_wire("example.com", 1);
        let parsed = parse_dns_query(&wire).expect("valid generated wire query");
        let q = parsed.question.expect("question exists");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, 1);

        // Synthetic response wire for example.com -> 93.184.216.34
        let mut resp = wire.clone();
        resp[2] = (resp[2] | 0x80) & 0xFB; // QR = 1
        resp[3] = (resp[3] | 0x80) & 0xF0; // RA = 1
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        // Answer record: pointer 0xC00C, type A (1), class IN (1), TTL 300, len 4, IP 93.184.216.34
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]);
        resp.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]);

        let (rcode, answers) = parse_answers_for_doh_json(&resp, "example.com");
        assert_eq!(rcode, 0);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].data, "93.184.216.34");
        assert_eq!(answers[0].ttl, 300);
        assert_eq!(answers[0].r#type, 1);
    }

    #[test]
    fn test_parse_dns_query_compression_pointer() {
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[0x03, b's', b'u', b'b', 0xC0, 22]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=1, QCLASS=1
        pkt.extend_from_slice(&[
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
        ]);

        let parsed = parse_dns_query(&pkt).expect("compressed query should parse");
        let q = parsed.question.expect("question exists");
        assert_eq!(q.name, "sub.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(parsed.question_bytes_len, 10);
    }

    #[test]
    fn test_parse_dns_query_pointer_loop_safe() {
        let pkt = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0,
            0x0C, // points to offset 12 (itself)
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(
            parse_dns_query(&pkt).is_none(),
            "pointer loop must return None safely"
        );
    }

    #[test]
    fn test_parse_dns_query_malformed_packets() {
        // Buffer too short
        assert!(parse_dns_query(&[0x12, 0x34]).is_none());

        // Label length > 63
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 64,
        ];
        pkt.extend_from_slice(&[b'a'; 64]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_query(&pkt).is_none());

        // Truncated packet before QTYPE/QCLASS
        let pkt_trunc = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'f',
            b'o', b'o', 0x00, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&pkt_trunc).is_none());

        // Strict mode (allow_8bit: false) rejects non-hostname characters (newline, colon)
        let pkt_newline = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, b'b',
            b'a', b'd', b'\n', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query_opts(&pkt_newline, false).is_none());

        let pkt_colon = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'b',
            b'a', b'd', b':', b'1', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query_opts(&pkt_colon, false).is_none());

        // Full RFC 1035 / RFC 2181 8-bit mode (allow_8bit: true, default) safely accepts and decodes
        let parsed_colon = parse_dns_query(&pkt_colon).expect("RFC 1035 allows colons in labels");
        assert_eq!(parsed_colon.question.unwrap().name, "bad:1.com");

        let parsed_nl =
            parse_dns_query(&pkt_newline).expect("RFC 1035 presentation escapes control chars");
        assert_eq!(parsed_nl.question.unwrap().name, "bad\\010.com");
    }

    #[test]
    fn test_parse_dns_query_rfc1035_8bit_labels() {
        // 1. DNS-SD service instance with spaces and parentheses
        let sd_name = "Printer (Room 101)._ipp._tcp.local";
        let wire = build_query_wire(sd_name, 1);
        let parsed = parse_dns_query(&wire).expect("DNS-SD query with spaces should parse");
        assert_eq!(
            parsed.question.unwrap().name,
            "printer (room 101)._ipp._tcp.local"
        );

        // 2. Specialized TXT / SPF / DKIM characters (=, +, /)
        let txt_name = "v=spf1._tag+1.example.com";
        let wire = build_query_wire(txt_name, 16);
        let parsed = parse_dns_query(&wire).expect("Query with = and + should parse");
        assert_eq!(parsed.question.unwrap().name, "v=spf1._tag+1.example.com");

        // 3. Label containing an internal dot escaped as \.
        let dot_name = "foo\\.bar.example.com";
        let wire = build_query_wire(dot_name, 1);
        let parsed = parse_dns_query(&wire).expect("Query with internal escaped dot should parse");
        assert_eq!(parsed.question.unwrap().name, "foo\\.bar.example.com");

        // 4. Non-ASCII UTF-8 label (e.g. café.fr)
        let utf8_name = "café.fr";
        let wire = build_query_wire(utf8_name, 1);
        let parsed = parse_dns_query(&wire).expect("UTF-8 label should parse");
        assert_eq!(parsed.question.unwrap().name, "café.fr");

        // 5. Binary octet escaped via \DDD (e.g. 0xFF = 255)
        let mut bin_pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        bin_pkt.push(1);
        bin_pkt.push(0xFF);
        bin_pkt.extend_from_slice(&[0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01]);
        let parsed =
            parse_dns_query(&bin_pkt).expect("Binary 8-bit octet should parse with decimal escape");
        assert_eq!(parsed.question.unwrap().name, "\\255.com");
    }

    #[test]
    fn test_parse_dns_query_root_domain() {
        let pkt = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // Root label
            0x00, 0x02, // QTYPE = NS
            0x00, 0x01, // QCLASS = IN
        ];
        let parsed = parse_dns_query(&pkt).expect("root domain query is valid");
        let q = parsed.question.expect("question exists");
        assert_eq!(q.name, "");
        assert_eq!(q.qtype, 2);
    }

    #[test]
    fn test_build_ddr_response() {
        // Query for _dns.resolver.arpa SVCB (64)
        let mut pkt = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for l in ["_dns", "resolver", "arpa"] {
            pkt.push(l.len() as u8);
            pkt.extend_from_slice(l.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(&64u16.to_be_bytes()); // SVCB
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN

        let resp = build_ddr_response(&pkt).expect("DDR response generated");
        assert_eq!(&resp[0..2], &[0xAB, 0xCD]);
        assert_eq!(resp[3] & 0x0F, 0); // NOERROR
        assert_eq!(resp[6..8], [0, 0]); // No operator-supplied designation
        assert_eq!(resp.len(), pkt.len());
    }
}

/// Extracts all IPv4 addresses from the Answer section of a DNS response wire packet.
/// Used by the passive DNS timeline to record domain→IP history.
pub fn extract_a_records(buf: &[u8]) -> Vec<std::net::IpAddr> {
    let mut ips = Vec::new();
    if buf.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return ips;
    }

    let mut pos = 12;
    // Skip question section
    for _ in 0..qdcount {
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => return ips,
        };
        pos += 4;
        if pos > buf.len() {
            return ips;
        }
    }
    // Walk answers
    for _ in 0..ancount {
        if pos >= buf.len() {
            break;
        }
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(std::net::IpAddr::V4(Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )));
        } else if rtype == 28 && rdlen == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[pos..pos + 16]);
            ips.push(std::net::IpAddr::V6(Ipv6Addr::from(b)));
        }
        pos += rdlen;
    }
    ips
}

/// Minimum answer TTL. Truncated or malformed records cannot contribute a cache lifetime.
pub fn extract_min_ttl(wire: &[u8]) -> Option<u32> {
    let count = u16::from_be_bytes(wire.get(6..8)?.try_into().ok()?);
    min_record_ttl(wire, usize::from(count))
}

fn min_record_ttl(wire: &[u8], count: usize) -> Option<u32> {
    let questions = u16::from_be_bytes(wire.get(4..6)?.try_into().ok()?);
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_dns_name(wire, pos)? + 4;
    }
    let mut minimum = None;
    for _ in 0..count {
        let start = skip_dns_name(wire, pos)?;
        let header = wire.get(start..start + 10)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        pos = start + 10 + length;
        wire.get(..pos)?;
        if kind != 41 {
            let ttl = u32::from_be_bytes(header[4..8].try_into().ok()?);
            minimum = Some(minimum.map_or(ttl, |old: u32| old.min(ttl)));
        }
    }
    minimum
}

/// Freshness for a whole message, including negative replies with an authority SOA.
pub fn response_cache_ttl(wire: &[u8]) -> Option<u32> {
    let header = wire.get(..12)?;
    if header[2] & 0x82 != 0x80 || !matches!(header[3] & 15, 0 | 3) {
        return None;
    }
    let count = header[6..12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&bytes| usize::from(u16::from_be_bytes(bytes)))
        .sum();
    let ttl = min_record_ttl(wire, count)?;
    if header[3] & 15 == 3 || header[6..8] == [0, 0] {
        return Some(ttl.min(extract_soa_minimum_ttl(wire)?));
    }
    Some(ttl)
}

/// RFC 2308: Extract the SOA MINIMUM TTL from the Authority section of an NXDOMAIN/NODATA response.
/// Used for dynamic negative caching TTL instead of a hardcoded fallback.
/// Returns the smaller of the SOA TTL and MINIMUM, or None without a SOA.
pub fn extract_soa_minimum_ttl(wire: &[u8]) -> Option<u32> {
    if wire.len() < 12 {
        return None;
    }
    let rcode = wire[3] & 0x0F;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    // Only relevant for NXDOMAIN (3) or NODATA (NOERROR with no answers)
    if rcode != 3 && !(rcode == 0 && ancount == 0) {
        return None;
    }
    if nscount == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let mut pos = 12;
    // Skip question section
    for _ in 0..qdcount {
        pos = skip_dns_name(wire, pos)?;
        pos += 4;
        if pos > wire.len() {
            return None;
        }
    }
    // Skip answer section
    for _ in 0..ancount {
        pos = skip_dns_name(wire, pos)?;
        if pos + 10 > wire.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10 + rdlen;
        if pos > wire.len() {
            return None;
        }
    }
    // Parse authority section looking for SOA (type 6)
    for _ in 0..nscount {
        if pos >= wire.len() {
            return None;
        }
        let name_end = skip_dns_name(wire, pos)?;
        if name_end + 10 > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[name_end], wire[name_end + 1]]);
        let rdlen = u16::from_be_bytes([wire[name_end + 8], wire[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        if rtype == 6 {
            // SOA RDATA: MNAME + RNAME + SERIAL(4) + REFRESH(4) + RETRY(4) + EXPIRE(4) + MINIMUM(4)
            let after_mname = skip_dns_name(wire, rdata_start)?;
            let after_rname = skip_dns_name(wire, after_mname)?;
            // MINIMUM is at after_rname + 16 (skip SERIAL + REFRESH + RETRY + EXPIRE)
            let minimum_offset = after_rname + 16;
            if minimum_offset + 4 <= wire.len() && minimum_offset + 4 <= rdata_start + rdlen {
                let minimum = u32::from_be_bytes([
                    wire[minimum_offset],
                    wire[minimum_offset + 1],
                    wire[minimum_offset + 2],
                    wire[minimum_offset + 3],
                ]);
                let soa_ttl = u32::from_be_bytes(wire[name_end + 4..name_end + 8].try_into().ok()?);
                return Some(minimum.min(soa_ttl));
            }
        }
        pos = rdata_start + rdlen;
        if pos > wire.len() {
            return None;
        }
    }
    None
}

/// Splits a domain name on unescaped dots (RFC 1035 §5.1), preserving escaped dots (`\.`).
pub fn split_domain_labels(domain: &str) -> Vec<String> {
    let clean = domain.trim();
    if clean.is_empty() || clean == "." {
        return Vec::new();
    }
    let mut labels = Vec::new();
    let mut current = String::new();
    let mut escaped = false;

    for ch in clean.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
            current.push(ch);
        } else if ch == '.' {
            if !current.is_empty() {
                labels.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        labels.push(current);
    }
    labels
}

/// Unescapes an RFC 1035 §5.1 presentation label back to raw wire bytes.
pub fn unescape_label_to_bytes(label: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(label.len());
    let mut chars = label.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            // Check if next 3 chars are decimal digits (\DDD)
            let mut is_ddd = false;
            if let Some(&c1) = chars.peek() {
                if c1.is_ascii_digit() {
                    let mut ddd_str = String::with_capacity(3);
                    ddd_str.push(c1);
                    let mut clone = chars.clone();
                    clone.next(); // skip c1
                    if let Some(c2) = clone.next() {
                        if c2.is_ascii_digit() {
                            ddd_str.push(c2);
                            if let Some(c3) = clone.next() {
                                if c3.is_ascii_digit() {
                                    ddd_str.push(c3);
                                    if let Ok(val) = ddd_str.parse::<u8>() {
                                        bytes.push(val);
                                        chars.next(); // consume c1
                                        chars.next(); // consume c2
                                        chars.next(); // consume c3
                                        is_ddd = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !is_ddd {
                if let Some(next_ch) = chars.next() {
                    let mut b = [0u8; 4];
                    bytes.extend_from_slice(next_ch.encode_utf8(&mut b).as_bytes());
                }
            }
        } else {
            let mut b = [0u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
        }
    }
    bytes
}

/// Builds a standard recursive DNS query wire packet for a domain and qtype.
pub fn build_query_wire(domain: &str, qtype: u16) -> Vec<u8> {
    try_build_query_wire(domain, qtype).unwrap_or_default()
}

/// Build only representable DNS names. Never resolve a different name by dropping a label.
pub fn try_build_query_wire(domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let domain = domain.trim();
    if domain.is_empty() || domain.len() > 1020 {
        return None;
    }
    let labels = split_domain_labels(domain);
    let joined = labels.join(".");
    if domain != "." && domain != joined && domain.strip_suffix('.') != Some(&joined) {
        return None;
    }
    let mut wire = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in labels {
        if label.bytes().rev().take_while(|&b| b == 92).count() % 2 != 0 {
            return None;
        }
        let octets = unescape_label_to_bytes(&label);
        if !(1..=63).contains(&octets.len()) {
            return None;
        }
        wire.push(octets.len() as u8);
        wire.extend_from_slice(&octets);
    }
    wire.push(0);
    if wire.len() - 12 > 255 {
        return None;
    }
    wire.extend_from_slice(&qtype.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    Some(wire)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DohAnswerRecord {
    pub name: String,
    pub r#type: u16,
    #[serde(rename = "TTL")]
    pub ttl: u32,
    pub data: String,
}

/// Safely parse a DNS domain name from a packet starting at pos, following compression pointers.
pub fn parse_domain_name_at(buf: &[u8], pos: usize) -> Option<String> {
    parse_name_with_offset(buf, pos).map(|(name, _)| {
        if name.is_empty() {
            ".".to_string()
        } else {
            name
        }
    })
}

/// Parses the answers from a raw wire DNS response into RFC 8427 format.
/// Returns (rcode, answers).
pub fn parse_answers_for_doh_json(buf: &[u8], query_domain: &str) -> (u8, Vec<DohAnswerRecord>) {
    if buf.len() < 12 {
        return (2, Vec::new()); // SERVFAIL
    }
    let rcode = buf[3] & 0x0F;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return (rcode, Vec::new());
    }

    let mut pos = 12;
    // Skip question section
    for _ in 0..qdcount {
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => return (rcode, Vec::new()),
        };
        pos += 4;
        if pos > buf.len() {
            return (rcode, Vec::new());
        }
    }

    let mut answers = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        if pos >= buf.len() {
            break;
        }
        // Parse record name
        let rec_name = parse_domain_name_at(buf, pos).unwrap_or_else(|| query_domain.to_string());
        // Skip over the name in the record
        pos = match skip_dns_name(buf, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }

        let data = match rtype {
            1 if rdlen == 4 => {
                format!(
                    "{}.{}.{}.{}",
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3]
                )
            }
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[pos..pos + 16]);
                std::net::Ipv6Addr::from(octets).to_string()
            }
            5 => parse_domain_name_at(buf, pos).unwrap_or_else(|| "<unknown>".to_string()),
            16 => {
                if rdlen > 1 {
                    String::from_utf8_lossy(&buf[pos + 1..pos + rdlen]).to_string()
                } else {
                    String::new()
                }
            }
            _ => buf[pos..pos + rdlen]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>(),
        };

        answers.push(DohAnswerRecord {
            name: if rec_name.ends_with('.') {
                rec_name
            } else {
                format!("{}.", rec_name)
            },
            r#type: rtype,
            ttl,
            data,
        });

        pos += rdlen;
    }

    (rcode, answers)
}

#[cfg(test)]
mod extra_tests {
    use super::*;

    #[test]
    fn test_append_ede_to_response_no_opt() {
        // Simple response without OPT RR
        let mut wire = build_blocked_response(
            &[
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x65,
                0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00,
                0x01,
            ],
            true,
        );
        let orig_len = wire.len();
        append_ede_to_response(&mut wire, 15, "Blocked");
        // Should be longer now (OPT RR added)
        assert!(wire.len() > orig_len);
        // ARCOUNT should be 1
        let arcount = u16::from_be_bytes([wire[10], wire[11]]);
        assert_eq!(arcount, 1);
    }

    #[test]
    fn test_dns0x20_randomization_alters_casing() {
        // Build a simple query for "example.com" A
        let wire = build_query_wire("example.com", 1);
        let randomized = apply_dns0x20_randomization(&wire);
        // The wire should have same length
        assert_eq!(wire.len(), randomized.len());
        // At least check it doesn't corrupt structure (parseable)
        let parsed = parse_dns_query(&randomized);
        assert!(parsed.is_some());
        let q = parsed.unwrap().question.unwrap();
        // Name should still be example.com (case-insensitive)
        assert_eq!(q.name.to_ascii_lowercase(), "example.com");
    }

    #[test]
    fn test_build_any_minimal_response() {
        let wire = build_query_wire("example.com", 255);
        let resp = build_any_minimal_response(&wire);
        assert!(resp.is_some());
        let r = resp.unwrap();
        assert!(r.len() > 12);
        // ANCOUNT = 1
        let ancount = u16::from_be_bytes([r[6], r[7]]);
        assert_eq!(ancount, 1);
        // RCODE = 0 (NOERROR)
        assert_eq!(r[3] & 0x0F, 0);

        // Returns None for non-ANY
        let wire_a = build_query_wire("example.com", 1);
        assert!(build_any_minimal_response(&wire_a).is_none());
    }

    #[test]
    fn test_process_ecs_option_strip_and_passthrough() {
        let wire = build_query_wire("example.com", 1);
        // Passthrough leaves wire untouched
        let pt = process_ecs_option(&wire, EcsMode::Passthrough);
        assert_eq!(pt, wire);
        // Strip on wire without OPT RR leaves wire untouched
        let st = process_ecs_option(&wire, EcsMode::Strip);
        assert_eq!(st, wire);
    }

    #[test]
    fn test_extract_soa_minimum_ttl_edge_cases() {
        let empty = vec![0u8; 6];
        assert_eq!(extract_soa_minimum_ttl(&empty), None);
        let noerror_no_soa = vec![0u8; 12];
        assert_eq!(extract_soa_minimum_ttl(&noerror_no_soa), None);
    }

    #[test]
    fn test_dns_cookie_generate_and_verify() {
        let secret = b"secret-token-key-for-test-32bytes";
        let client_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let client_cookie = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let now = 1_700_000_000;

        let server_cookie = generate_server_cookie(secret, client_ip, &client_cookie, now);
        assert_eq!(server_cookie.len(), 16);
        assert_eq!(server_cookie[0], 0x01);

        // Verification success with matching parameters
        assert!(verify_server_cookie(
            secret,
            client_ip,
            &client_cookie,
            &server_cookie,
            now + 60
        ));

        // Verification failure with different client IP
        let diff_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 99));
        assert!(!verify_server_cookie(
            secret,
            diff_ip,
            &client_cookie,
            &server_cookie,
            now + 60
        ));

        // Verification failure when expired (>3600s)
        assert!(!verify_server_cookie(
            secret,
            client_ip,
            &client_cookie,
            &server_cookie,
            now + 7200
        ));

        // Append cookie to wire test
        let mut wire = build_query_wire("example.com", 1);
        let orig_len = wire.len();
        append_cookie_to_response(&mut wire, &client_cookie, &server_cookie);
        assert!(wire.len() > orig_len);

        let parsed_cookie = parse_dns_cookie(&wire);
        assert!(parsed_cookie.is_some());
        let (cc, sc) = parsed_cookie.unwrap();
        assert_eq!(cc, client_cookie.to_vec());
        assert_eq!(sc, Some(server_cookie));
    }

    #[test]
    fn test_truncate_response_properly() {
        let wire = build_query_wire("example.com", 1);
        // Under limit: untouched
        let res_no_trunc = truncate_response_properly(&wire, 1232);
        assert_eq!(res_no_trunc, wire);

        // Exceeds limit: truncated cleanly with TC=1 and zero answer/auth/addl records
        let res_trunc = truncate_response_properly(&wire, 10);
        assert!(res_trunc.len() <= wire.len());
        // TC bit set (byte 2 bit 1)
        assert_ne!(res_trunc[2] & 0x02, 0);
    }

    #[test]
    fn test_parse_name_malicious_compression_pointer_loops_and_bounds() {
        // 1. Direct cyclic pointer: offset 12 has [0xC0, 0x0C] (points to itself)
        let mut loop_wire = vec![0u8; 12];
        loop_wire.extend_from_slice(&[0xc0, 0x0c]);
        assert_eq!(
            parse_name_with_offset(&loop_wire, 12),
            None,
            "Direct cyclic pointer must be rejected safely"
        );

        // 2. Ping-pong pointer loop: offset 12 -> 14, offset 14 -> 12
        let mut pingpong = vec![0u8; 12];
        pingpong.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c]);
        assert_eq!(
            parse_name_with_offset(&pingpong, 12),
            None,
            "Ping-pong cyclic pointer loop must be rejected safely"
        );

        // 3. Out-of-bounds pointer: points to byte 250 in a 14-byte packet
        let mut oob = vec![0u8; 12];
        oob.extend_from_slice(&[0xc0, 0xfa]);
        assert_eq!(
            parse_name_with_offset(&oob, 12),
            None,
            "Out-of-bounds compression pointer must return None"
        );

        // 4. Overlong label length: byte specifies length 64 (> 63 limit per RFC 1035 §2.3.4)
        let mut overlong_label = vec![0u8; 12];
        overlong_label.push(64); // invalid label length
        overlong_label.extend_from_slice(&[b'a'; 64]);
        overlong_label.push(0);
        assert_eq!(
            parse_name_with_offset(&overlong_label, 12),
            None,
            "Labels exceeding 63 bytes must be rejected"
        );

        // 5. Valid RFC 1035 multi-hop compression pointer traversal:
        // Position 12: "example" (7 bytes) + "com" (3 bytes) + 0 (end of root)
        // Position 25: "api" (3 bytes) + pointer to position 12 (0xC0, 0x0C)
        let mut valid_compressed = vec![0u8; 12];
        // "example.com"
        valid_compressed.push(7);
        valid_compressed.extend_from_slice(b"example");
        valid_compressed.push(3);
        valid_compressed.extend_from_slice(b"com");
        valid_compressed.push(0); // pos 25

        // "api" + pointer to 12
        let api_pos = valid_compressed.len();
        valid_compressed.push(3);
        valid_compressed.extend_from_slice(b"api");
        valid_compressed.extend_from_slice(&[0xc0, 0x0c]); // pointer to example.com

        let parsed = parse_name_with_offset(&valid_compressed, api_pos);
        assert!(parsed.is_some());
        let (name, next_pos) = parsed.unwrap();
        assert_eq!(name, "api.example.com");
        assert_eq!(next_pos, api_pos + 1 + 3 + 2);
    }

    #[test]
    fn whole_message_ttl_covers_each_section_and_respects_zero() {
        let mut wire = build_query_wire("sample.example", 1);
        wire[2] = 0x81;
        wire[3] = 0x80;
        wire[7] = 2;
        for ttl in [300u32, 0] {
            wire.extend_from_slice(&[192, 12, 0, 1, 0, 1]);
            wire.extend_from_slice(&ttl.to_be_bytes());
            wire.extend_from_slice(&[0, 4, 8, 8, 8, 8]);
        }
        assert_eq!(response_cache_ttl(&wire), Some(0));
        crate::dns::cache::DnsCache::decrement_response_ttl(&mut wire, 1);
        assert_eq!(extract_min_ttl(&wire), Some(0));
        wire[7] = 1;
        wire[11] = 1;
        assert_eq!(response_cache_ttl(&wire), Some(0));
        wire[2] |= 2;
        assert_eq!(response_cache_ttl(&wire), None);
    }

    #[test]
    fn outbound_query_keeps_edns_layout_and_removes_client_identifiers() {
        let mut query = ensure_edns0_do_bit(&build_query_wire("example.org", 1));
        let end = query.len();
        query[end - 2..].copy_from_slice(&24u16.to_be_bytes());
        query.extend_from_slice(&[0, 8, 0, 8, 0, 1, 32, 0, 192, 0, 2, 1]);
        query.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let forwarded = prepare_forwarded_query(&query).unwrap();
        assert_eq!(forwarded.len(), query.len());
        assert!(dnssec_ok(&forwarded));
        for option in forwarded[end..].as_chunks::<12>().0 {
            assert_eq!(option[..4], [0, 12, 0, 8]);
            assert_eq!(option[4..], [0; 8]);
        }
    }

    #[test]
    fn checker_disabled_and_dnssec_ok_requests_bypass_ordinary_cache() {
        let regular = build_query_wire("example.com", 1);
        let can_share = |wire: &[u8]| {
            let request = parse_dns_query(wire).unwrap();
            can_share_recursive_cache(wire, &request.question.unwrap(), request.flags)
        };
        assert!(can_share(&regular));
        assert!(!can_share(&ensure_edns0_do_bit(&regular)));
        let mut checking_disabled = regular.clone();
        checking_disabled[3] |= 0x10;
        assert!(!can_share(&checking_disabled));
        let mut chaos = regular;
        *chaos.last_mut().unwrap() = 3;
        assert!(!can_share(&chaos));
    }

    #[test]
    fn test_has_edns_and_append_ede_if_edns_compliance() {
        // 1. Query without EDNS (ARCOUNT = 0)
        let mut wire_no_edns = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        wire_no_edns.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert!(!has_edns(&wire_no_edns));

        let mut resp_no_edns = build_sinkhole_response(&wire_no_edns);
        let orig_len = resp_no_edns.len();
        append_ede_if_edns(&mut resp_no_edns, &wire_no_edns, 15, "BLOCKED");
        // Must NOT append OPT RR to non-EDNS query response (RFC 6891 §6.1.1)
        assert_eq!(resp_no_edns.len(), orig_len);
        let arcount = u16::from_be_bytes([resp_no_edns[10], resp_no_edns[11]]);
        assert_eq!(arcount, 0);

        // 2. Query with EDNS0 (ARCOUNT = 1 with Type 41 OPT RR)
        let wire_with_edns = ensure_edns0_do_bit(&wire_no_edns);
        assert!(has_edns(&wire_with_edns));

        let mut resp_with_edns = build_sinkhole_response(&wire_with_edns);
        append_ede_if_edns(&mut resp_with_edns, &wire_with_edns, 15, "BLOCKED");
        // Must append OPT RR with EDE to EDNS query response
        assert!(resp_with_edns.len() > orig_len);
        let arcount_edns = u16::from_be_bytes([resp_with_edns[10], resp_with_edns[11]]);
        assert_eq!(arcount_edns, 1);
    }

    #[test]
    fn test_dual_stack_canonical_cookie_verification() {
        let secret = b"super-secure-production-cookie-token-secret-64-characters-long!";
        let client_cookie = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11];
        let now = 1700000000u32;

        // Generated with IPv4-mapped IPv6 address (::ffff:192.0.2.42)
        let mapped_v6: std::net::IpAddr = "::ffff:192.0.2.42".parse().unwrap();
        let server_cookie = generate_server_cookie(secret, mapped_v6, &client_cookie, now);

        // Verified with native IPv4 address (192.0.2.42)
        let native_v4: std::net::IpAddr = "192.0.2.42".parse().unwrap();
        assert!(verify_server_cookie(
            secret,
            native_v4,
            &client_cookie,
            &server_cookie,
            now
        ));
    }
}
