# AmarDNS v1.0.45

**Autonomous Zero-GC Edge DNS Security Gateway & Threat Intelligence Engine in Rust**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://www.rust-lang.org/)
[![Security Policy](https://img.shields.io/badge/Security-Policy_Active-brightgreen.svg)](SECURITY.md)
[![Security Audit](https://github.com/0abir/amardns/actions/workflows/security-audit.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/security-audit.yml)
[![Fuzzing](https://github.com/0abir/amardns/actions/workflows/fuzz.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/fuzz.yml)
[![Docker](https://github.com/0abir/amardns/actions/workflows/build-and-publish.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/build-and-publish.yml)
[![Memory](https://img.shields.io/badge/Memory-Zero_GC_40MB_Base_200MB_Cap-green.svg)](#zero-allocation-memory-architecture)
[![Latency](https://img.shields.io/badge/Latency-P95_<5ms-brightgreen.svg)](#singleflight-coalescing--hedged-upstream-racing)
[![Tests](https://img.shields.io/badge/Tests-180%20Passed%20(100%25)-success.svg)](#testing--verification)

---

## Overview

**AmarDNS v1.0.45** is an enterprise-grade, asynchronous recursive DNS security resolver written in pure **Rust** (Edition 2024). It delivers high-throughput **DNS-over-HTTPS (DoH, RFC 8484)**, **DNS-over-HTTP/3 (DoH3, RFC 9114)**, **DNS-over-QUIC (DoQ, RFC 9250)**, **DNS-over-TLS (DoT, RFC 7858)**, and standard **UDP/TCP Port 53 (RFC 1035)** endpoints with native **End-to-End Encryption** and **DNSSEC Validation (RFC 4034/5155)**.

Engineered with a **zero garbage-collection architecture**, AmarDNS indexes over **900,000 malicious domains in just 4 MB of RAM** and delivers sub-millisecond in-memory cache resolutions with automatic upstream hedging, cryptographic DNSSEC validation, singleflight deduplication, zstd-compressed response caching, and an 8-feature online heuristic threat classifier (Shannon entropy DGA detection, Markov bigram analysis, and logistic regression).

Powered by modern async infrastructure:
- **Quinn 0.11 & h3 0.0.8** pure Rust QUIC and HTTP/3 transport engine with zero head-of-line blocking.
- **Axum 0.8** high-performance HTTP/1.1 & HTTP/2 engine with zero-copy stream processing.
- **Rustls 0.23** memory-safe edge TLS termination with ALPN and PROXY protocol v2 support.
- **rcgen 0.14** self-signed X.509 certificate generation for local TLS.
- **Zstandard (zstd) 0.14** level-1 wireformat compression cache for instant (~1µs) decompression.
- **Tokio 1.39** multi-threaded asynchronous runtime.

---

## Public Edge Endpoints

AmarDNS is deployed across Anycast edge nodes with low-latency DNS resolution and real-time telemetry:

| Protocol / Surface | Endpoint / Hostname | Port | Usage / Client Configuration |
| :--- | :--- | :--- | :--- |
| **DNS-over-HTTPS (DoH)** | `https://<your-domain>/dns-query` | `443/tcp` | Browsers, iOS/macOS Encrypted DNS profiles, `cloudflared`, `dnscrypt-proxy` |
| **DNS-over-HTTP/3 (DoH3)** | `https://<your-domain>/dns-query` | `443/udp` | HTTP/3 QUIC clients, modern browsers with Alt-Svc / H3 support |
| **DNS-over-QUIC (DoQ)** | `<your-domain>` | `853/udp` | AdGuard Home, DNSCloak, mobile QUIC DNS clients (RFC 9250) |
| **DNS-over-TLS (DoT)** | `<your-domain>` | `853/tcp` | Android Private DNS, stubby, systemd-resolved (RFC 7858) |
| **DoH JSON REST API** | `https://<your-domain>/resolve` | `443/tcp` | Web inspector, command-line scripts (`curl "https://<your-domain>/resolve?name=google.com&type=A"`) |
| **Plain DNS (IPv6/IPv4)** | `<your-ip-address>` | `53/udp`, `53/tcp` | Standard recursive DNS forwarding with EDNS(0) cookies |
| **Edge Dashboard & Console** | `https://<your-domain>/` or `/{key}` | `443/tcp` | Live telemetry matrix, neural brain inspector, threat feeds |
| **Public Setup Docs** | `https://<your-domain>/help` or `/docs` | `443/tcp` | Client configuration guide for Windows, macOS, Linux, iOS, Android |
| **Security Architecture** | `https://<your-domain>/security` | `443/tcp` | DNSSEC, hole-punching, rate limiter, and memory governor details |
| **Privacy Policy & Terms** | `https://<your-domain>/privacy`, `/terms`| `443/tcp` | DNS data handling, RFC 7871 ECS stripping, and service terms |
| **Crawler & Sitemap Index** | `https://<your-domain>/robots.txt`, `/sitemap.xml` | `443/tcp` | RFC-compliant web crawlers, search indexers, and automated sitemap |
| **PWA Web Manifest** | `https://<your-domain>/manifest.json` | `443/tcp` | Progressive Web App standalone metadata and icons |

---

## System Architecture

```
Incoming Query (DoH / DoH3 / DoQ / DoT / Plain 53)
       │
       ▼
 ┌───────────────────────────────────────────────────────────┐
 │ 1. Edge Shielding & Rate Limiter (Dual-Token Bucket)      │
 └─────────────────────────────┬─────────────────────────────┘
                               ▼
 ┌───────────────────────────────────────────────────────────┐
 │ 2. Exact Whitelist (Priority 1)                           │── Match ──► ALLOW (Bypasses all checks)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 3. Exact Block Hole-Punch (Priority 2)                    │── Match ──► BLOCK (Punches through wildcard whitelists)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 4. Wildcard Whitelist (Priority 3)                        │── Match ──► ALLOW (Protects remaining subdomains)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 5. Custom Wildcard Blocklist (Priority 4)                 │── Match ──► BLOCK (User-defined regex/wildcards)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 6. Heuristic Threat Classifier: 8-feature logistic regression + Markov + Shannon DGA │── Match ──► BLOCK (Intercepts zero-day algorithmic threats)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 7. Global Threat Feed Bloom Filter (Priority 6)           │── Match ──► BLOCK (900,000+ threat domain suffix walk)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ No Match
 ┌───────────────────────────────────────────────────────────┐
 │ 8. AeroCache & Zstd Fast-Negative Filter                  │── Hit ────► Instant In-Memory Serve (Sub-ms)
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ Cache Miss
 ┌───────────────────────────────────────────────────────────┐
 │ 9. Hedged Upstream Race with Singleflight Deduplication   │
 │    • Dynamic EWMA Latency Ranking                         │
 │    • Singleflight In-Flight Coalescing (Zero Duplication) │
 │    • Self-Healing Circuit Breakers                        │
 └─────────────────────────────┬─────────────────────────────┘
                               ▼ Upstream Response
 ┌───────────────────────────────────────────────────────────┐
 │ 10. DNSSEC Cryptographic Validation (RFC 4034/4035/5155)  │
 │     • Root Anchor Chain Verification (IANA PKCS#7)        │
 │     • Authenticated Denial of Existence (NSEC/NSEC3)      │
 └─────────────────────────────┬─────────────────────────────┘
                               ▼
 ┌───────────────────────────────────────────────────────────┐
 │ 11. DNS Rebinding Sanitizer (RFC 1918 / Loopback Filter)  │
 └─────────────────────────────┬─────────────────────────────┘
                               ▼
                        Client Response
```

---

## Core Subsystems

### 1. Multi-Protocol Edge Ingestion
- **DNS-over-HTTPS (DoH, RFC 8484)**: Binary wireformat queries over HTTP/2 and HTTP/1.1 via `POST /dns-query` and `GET /dns-query?dns=...`.
- **DoH JSON REST API (RFC 8427)**: Browser-testable JSON endpoint via `GET /resolve?name=example.com&type=A`.
- **DNS-over-TLS (DoT, RFC 7858)**: Strict TLS on port `853` with ALPN `dot` negotiation and PROXY protocol v2 support for client IP preservation behind Anycast proxies.
- **Plain UDP/TCP Port 53 (RFC 1035)**: Standard recursive forwarding with EDNS(0) Cookie (RFC 7873) spoof protection and seamless TCP fallback for responses exceeding 512 bytes.

### 2. Zero-Allocation Memory Architecture & Resource Optimization
- **Custom Zero-Copy Wire Parser**: Direct bit-level RFC 1035 parsing and serialization in `src/dns/parser.rs` with zero heap allocations on query hot paths.
- **Dual-Hash Threat Bloom Filter**: Indexes **900,000+ domains** in **4 MB of RAM** ($2^{25}$ bits, $k=7$ probes). False-positive probability is mathematically capped at $< 0.00005\%$ ($< 1 \text{ in } 2,000,000$).
- **Dual-Hash Whitelist Bloom Filter**: Indexes **2,800+ authoritative domains** in **32 KB of RAM**, fitting entirely inside CPU L1/L2 data cache.
- **Kirsch-Mitzenmacher Double-Hashing**: Dual independent 64-bit mixers (FNV-1a prime mixer + Wyhash rotated multiplier) finished with SplitMix64 and odd coprime stepping (`h2 | 1`).
- **Power-of-Two Masking**: Bitset dimensions are constrained to $2^B$, replacing CPU division (`%`) with single-cycle bitwise masking (`&`).
- **Response Compression Cache (Zstd level-1)**: Compresses multi-record answers using `zstd 0.14` level-1, reducing RAM consumption by 40-60% while decompressing in ~1µs with capacity for **150,000 cached wire records**.
- **Memory governor**. Samples process RSS every five seconds and adds a configurable 40 MiB baseline by default. At 70% of the configured target it runs maintenance, and at 87.5% it sheds caches. Set a separate container or VM limit to enforce a hard ceiling.
- **Minimal Container Footprint**: Compiles to a static musl binary housed in a **Docker Scratch container (< 15 MB)**.

### 3. Strict Hole-Punching Rule Hierarchy
1. **Exact Whitelist (Priority 1)**: Explicit domain approvals always take absolute precedence.
2. **Exact Block Hole-Punch (Priority 2)**: Explicit subdomain blocks punch directly through broad wildcard whitelists (e.g., `*.apple.com` is whitelisted, but `analytics.apple.com` is explicitly blocked, while `apple.com` and `icloud.com` remain allowed).
3. **Wildcard Whitelist (Priority 3)**: Approves all remaining subdomains under an authorized apex domain.
4. **Custom Wildcard Blocklist (Priority 4)**: User-defined blocking rules.
5. **Heuristic Threat Classifier (Priority 5)**: Real-time DGA Shannon entropy ($H > 3.65$), homoglyph Levenshtein distance, and 8-feature online logistic regression (SGD, lr=0.01) with a Markov bigram table for sequence-aware domain classification.
6. **Global Threat Feed Bloom Filter (Priority 6)**: Suffix-walking verification against 900,000+ malicious domains.

### 4. Singleflight Coalescing & Hedged Upstream Racing
- **Singleflight Deduplication**: When multiple clients concurrently request the same cache-miss domain, AmarDNS coalesces the requests into a single in-flight upstream lookup. All waiting clients share the single response, eliminating upstream stampedes (thundering herd).
- **Speculative Hedged Racing**: Resolves queries against top-ranked providers (Cloudflare, Google, Quad9, Mullvad, CleanBrowsing, ControlD). The primary resolver is fired at $0\text{ms}$; if unanswered by $10\text{ms}$, a secondary hedged race begins in parallel to eliminate tail latency.
- **Dynamic EWMA Ranking & Circuit Breakers**: Upstreams are ranked continuously by exponentially weighted moving average latency. Nodes exhibiting consecutive errors or timeouts are isolated automatically and self-healed upon recovery.

### 5. DNSSEC Cryptographic Validation
- **RFC 4034 / 4035 / 5155 Validation Engine**: Verifies cryptographic signatures (`RRSIG`), DNS public keys (`DNSKEY`), and Delegation Signer (`DS`) records from the domain up to the root.
- **Authenticated Denial of Existence**: Validates `NSEC` and `NSEC3` proofs to mathematically verify non-existence without trusting unsigned `NXDOMAIN` responses.
- **Automated Root Anchor Sync with PKCS#7 Verification**: Periodically syncs root trust anchors directly from IANA with S/MIME PKCS#7 cryptographic signature validation (`src/dns/pkcs7.rs`).
- **EDNS(0) Signaling**: Correctly negotiates the `DO` (DNSSEC OK) bit and emits the `AD` (Authenticated Data) flag.

### 6. Security & Hardening Architecture
- **DNS Rebinding Sanitizer**: Strips upstream responses resolving to RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Carrier-Grade NAT (`100.64.0.0/10`), loopback (`127.0.0.0/8`), link-local, and IPv4-mapped IPv6 ranges to prevent internal intranet pivoting.
- **Host Header Shielding**: Enforces strict RFC 7230 §5.4 host validation, preventing host header spoofing and cache poisoning attacks.
- **Constant-Time HMAC Authentication**: Uses `ring::hmac` for constant-time token comparison, preventing timing side-channel attacks on master keys and access tokens.
- **Security Headers**: All HTTP responses emit strict security headers:
  - `Content-Security-Policy`: Disallows unsafe inline scripts and frames.
  - `Strict-Transport-Security`: `max-age=63072000; includeSubDomains; preload`.
  - `X-Content-Type-Options: nosniff`.
  - `X-Frame-Options: DENY`.
- **Zero-Vulnerability Supply Chain**:
  - 0 open CodeQL security vulnerabilities.
  - 0 RustSec CVE advisory warnings.
  - Minimal unprivileged scratch container without shell or package manager.

### 7. Dynamic Operating & Load-Balancing Modes
- **FAST MODE** ($\text{Stress} < 0.3$): Direct single-path resolution to the lowest-latency upstream node, zero racing overhead, instant SWR cache delivery.
- **BALANCED MODE** ($0.3 \le \text{Stress} \le 0.8$): Dual hedged upstream racing with EWMA load spreading across multiple providers.
- **RELIABLE / STRESS MODE** ($\text{Stress} > 0.8$ or $\text{RPS} > 100$): Parallel fan-out racing with singleflight deduplication and aggressive circuit breaking.
- **Access Modes**: `PUBLIC` (Open resolution with rate-limiting) vs. `PRIVATE` (Enforces Master Key or HMAC token validation).
- **Filtering Modes**: `ACTIVE` (Enforces threat blocking) vs. `DEACTIVE` (Audit/telemetry mode only).

### 8. Glassmorphic Real-Time Dashboard & Error Diagnostics
- **Zero-Dependency Web UI**: Real-time telemetry dashboard rendered directly from edge memory at `/` or `/{key}`.
- **Live Metrics**: Real-time RPS and peak RPS, latency histogram distribution ($<1\text{ms}$, $1\text{--}5\text{ms}$, $5\text{--}15\text{ms}$, $15\text{--}50\text{ms}$, $>50\text{ms}$), active client devices, threat heatmap, upstream health metrics, dynamic RAM allocation, singleflight coalescing count, and AI neural weights.
- **Modern Cyberpunk Error Pages**: Dark glassmorphic error pages for `404 Not Found`, `401 Unauthorized`, `403 Forbidden`, `405 Method Not Allowed`, and `500 Internal Error` with live node diagnostics (Client IP, Edge Region, Node UID, Requested Path).
- **Zero Emojis**: Clean typography, vector status indicators, and SVG icons.

### 9. Over-The-Air (OTA) Binary Updates & Self-Healing Watchdog
- **Standardized Binary Path**: The active running AmarDNS engine is always located at `/amardns`.
- **Automated Fallback Architecture**: Before applying an update, the current binary is automatically backed up to `/amardns.bak`. When a rollback or fallback is requested, `/amardns` is safely rotated to `/amardns-<version_number>` and `/amardns.bak` is restored to `/amardns`.
- **Signed binary updates**. The in-place updater requires a SHA-256 checksum and requires the architecture-specific Ed25519 signature by default. Set `REQUIRE_OTA_SIGNATURE=0` only for a deliberate checksum-only migration. The container image disables in-place updates by default. Roll out a new image to upgrade a container.
- **Safety Watchdog & Instant Auto-Recovery**: If `/amardns` is accidentally removed or corrupted, the built-in watchdog immediately intercepts the event, restores the software from the newest local archive (`/amardns-*`) or `/amardns.bak`, and triggers a fresh restart via `execve`.
- **Software Lifecycle Management**: Full control from the interactive console (`software list`, `software remove <file>`, `software fallback`, `software prune`, `rm <file>`) and REST APIs (`/api/system/software`, `/api/system/software/remove`, `/api/system/software/prune`).
- **Runtime Secrets**. Set `DNS_MASTER_KEY` and other credentials through the container environment.

---

## Getting Started

### Prerequisites
- [Rust 1.80+](https://www.rust-lang.org/tools/install) (Edition 2024)
- *Optional*: Docker or Podman for containerized deployment

### Build & Run Locally

```bash
# Clone repository
git clone https://github.com/0abir/amardns.git
cd amardns

# Run full test suite (155 tests)
cargo test

# Run in release mode (binds default ports 443, 853, 53)
cargo run --release
```

Local default listener endpoints:
- **DoH Wire & JSON**: `http://127.0.0.1:443/dns-query` and `http://127.0.0.1:443/resolve`
- **DoT (DNS-over-TLS)**: `127.0.0.1:853`
- **Plain DNS (UDP/TCP)**: `127.0.0.1:53`
- **Dashboard & Management Console**: `http://127.0.0.1:443/`

*(Note: If running unprivileged locally without root capabilities, customize ports via environment variables: `PORT=8443 DOT_PORT=8853 PLAIN_DNS_PORT=5053 cargo run --release`)*

---

## Docker Deployment

The multi-stage `Dockerfile` compiles AmarDNS with full Link-Time Optimization (LTO) against Alpine musl and outputs a minimal **Scratch container (< 12 MB)** with zero package managers, zero shells, and unprivileged port binding capabilities:

```bash
# Build Docker image
docker build -t amardns:latest .

# Run container with persistent WAL storage volume and all exposed DNS ports
docker run -d \
  --name amardns \
  --restart unless-stopped \
  -p 53:53/udp \
  -p 53:53/tcp \
  -p 443:443/tcp \
  -p 443:443/udp \
  -p 853:853/tcp \
  -p 853:853/udp \
  -v amardns_data:/data \
  amardns:latest
```

---

## Deployment (Docker / Container)

AmarDNS runs as a static zero-GC appliance inside a minimal scratch container (<12 MB) supporting both `linux/amd64` and `linux/arm64`:

```bash
# Pull and run directly from GitHub Container Registry
docker run -d \
  --name amardns \
  --restart always \
  -p 53:53/udp \
  -p 53:53/tcp \
  -p 443:443/tcp \
  -p 443:443/udp \
  -p 853:853/tcp \
  -p 853:853/udp \
  -v amardns_data:/data \
  -e DNS_ACCESS_MODE=public \
  -e LOG_LEVEL=info \
  ghcr.io/0abir/amardns:latest
```

---

## Configuration Reference

All settings are configured via environment variables matching `src/config.rs`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `443` | Local HTTP / DoH listening port. |
| `DOT_PORT` | `853` | Local DoT (DNS-over-TLS) TCP listening port. |
| `PLAIN_DNS_PORT` | `53` | Local plain UDP/TCP DNS listening port. |
| `PLAIN53_ENABLED` | `true` | Enables/disables port 53 plain UDP/TCP DNS listener. |
| `HOST` | `::` | Network binding interface (`::` for dual-stack IPv4/IPv6). |
| `UDP_HOST` | `::` | Binding interface for UDP Plain 53 service (`::` for dual-stack or custom IP). |
| `DB_PATH` | `/data/amardns.wal` | Filesystem path to the persistent Write-Ahead Log. |
| `LOG_LEVEL` | `info` | Logging verbosity (`error`, `warn`, `info`, `debug`, `trace`). |
| `DNS_MASTER_KEY` | *(empty)* | Master administrative API key for authentication and management. |
| `DNS_TOKEN_SECRET` | *(empty)* | 64-character secret for HMAC-signed view-only tokens. |
| `DNS_ACCESS_MODE` | `public` | Access policy: `public` (open resolver) or `private` (key or token required for DoH and DoH3, raw DNS transports return REFUSED). |
| `PLATFORM_DOMAIN` | `true` | Controls access via platform domain (`*.fly.dev`). Set `false` to restrict to custom domains only. Overridden to `true` if no custom domains are defined. |
| `CUSTOM_DOMAINS` | *(empty)* | Allowed custom hostnames, comma-separated (for example, `dns.example.com`). |
| `SAFE_BROWSING_KEYS` | *(empty)* | Optional comma-separated Google Safe Browsing v4 API keys. |
| `UPSTREAM_CRON` | `0 0 * * *` | Cron expression for background threat feed sync and ranking. |
| `UPSTREAM_TZ` | `Asia/Dhaka` | IANA timezone for scheduled maintenance tasks. |
| `TLS_ENABLED` | `false` | Enable native TLS for the TCP DoH and DoT listeners. |
| `BLOOM_THREAT_SIZE_MB` | `16` | Threat filter size in MiB. Rounded up to a power of two and bounded to a quarter of `TOTAL_MEM_CAP` so the previous and replacement filters can coexist. |
| `TLS_CERT_PATH` | *(empty)* | Optional path to custom TLS certificate file (X.509 PEM). |
| `TLS_KEY_PATH` | *(empty)* | Optional path to custom TLS private key file (PKCS#8 PEM). |
| `AMARDNS_RELEASE_CDN` | `https://cdn.amardns.workers.dev` | Optional HTTPS base URL override for the release CDN. |

### Release CDN

AmarDNS requests GitHub first for release checks and standalone update downloads. On HTTP 403 or 429 it retries the same request through the AmarDNS release CDN. Set `AMARDNS_RELEASE_CDN` to override the fallback URL. The mirror should serve these paths relative to the configured base URL.

- `/releases/latest`, `/releases?per_page=100`, and `/releases/tags/<tag>` serve the corresponding GitHub Releases API JSON.
- `/download/<tag>/<filename>` serves the release binary, SHA-256 checksum, and Ed25519 signature. Preserve the original asset names and bytes.

The latest-release check and release list each reuse successful responses for five minutes and failed responses for one minute. A mirror can continue serving previously published releases during a GitHub API rate limit. Standalone installation requires a valid checksum and verifies signatures whenever present. Container deployments use image rollouts.

### Release signing

The release workflow signs both standalone binaries with the persistent Ed25519 key in the `AMARDNS_RELEASE_SIGNING_KEY` GitHub Actions secret. It checks both binaries against their published SHA-256 checksums and verifies the signatures against the embedded public key before publishing either signature. Keep the same key for subsequent releases so installed updaters can verify them.

Installations that trust the previous public key need a one-time manual upgrade or container rollout to adopt the signing key introduced in v1.0.45.

To publish a signed rebuild without changing the embedded application version, manually run **Build, Publish Docker Image & Release Binary** with a `patch_revision` and `patch_stage`. Revision `1` at application version `1.0.45` starts at `v1.0.45-patch.1-alpha`. Promote the same source commit to `beta` after repeatable protocol, update, and rollback checks. Promotion reruns the test suite and republishes the exact signed assets and image manifest from the previous stage. Use `ultimate` only after the target deployment and a representative load test meet the acceptance criteria. Increment the patch revision if the source changes after a stage is released. Each stage is a signed prerelease that preserves the original release and `latest` image. Select its full tag explicitly in the dashboard. Use the `verify` stage to generate signed workflow artifacts for testing without creating a GitHub release or Git tag.


---

## Custom subdomain on Fly.io

1. Register the subdomain with your Fly app. Replace `dns.example.com` and `amardns` with your hostname and app name.

   ```sh
   fly certs add dns.example.com -a amardns
   fly certs setup dns.example.com -a amardns
   ```

2. At your DNS provider, add the CNAME shown by Fly for your subdomain, or use the A and AAAA records Fly lists. Add any verification record Fly requests. Check issuance with `fly certs check dns.example.com -a amardns`. [Fly.io custom domain guide](https://docs.fly.io/networking/custom-domain)
3. Set `CUSTOM_DOMAINS=dns.example.com` in the AmarDNS environment. To disable HTTP access via `*.fly.dev`, also set `PLATFORM_DOMAIN=false`. Include each live custom hostname in `CUSTOM_DOMAINS`; the host filter rejects unlisted hostnames even when Fly has issued their TLS certificates.
4. For DoH, configure Fly Proxy to terminate HTTPS on TCP 443 and forward HTTP to AmarDNS on its configured `PORT` with `HOST=0.0.0.0` and `TLS_ENABLED=false`. Fly provisions and renews the public certificate. Use `https://dns.example.com/dns-query` in your client. [Fly.io public services](https://docs.fly.io/networking/services)

Android Private DNS uses DoT on TCP 853. Fly Proxy can terminate TLS for a TCP service using its `tls` handler with `tls_options.alpn = ["dot"]`, forwarding the raw DNS stream to `DOT_PORT` with `TLS_ENABLED=false`. For TCP passthrough, configure AmarDNS with `TLS_ENABLED=true` and mount your own trusted PEM certificate and key with `TLS_CERT_PATH` and `TLS_KEY_PATH`. [Fly.io public services](https://docs.fly.io/networking/services)

Fly.io does not officially support passing QUIC through its UDP services. Use TCP DoH or DoT on Fly.io. Where you run AmarDNS with direct UDP access for DoQ or native DoH3, mount a trusted certificate and private key for the subdomain, arrange renewal externally, and restart AmarDNS after replacing the files. [Fly.io UDP and TCP guide](https://docs.fly.io/networking/udp-and-tcp)

---

## Router & Client Setup

### OpenWrt (`https-dns-proxy`)
```uci
config https-dns-proxy 'amardns_1'
    option listen_addr '127.0.0.1'
    option listen_port '5053'
    option user 'nobody'
    option group 'nogroup'
    option bootstrap_dns '9.9.9.9,1.1.1.1'
    option resolver_url 'https://<your-domain>/dns-query?client=router_primary'

config https-dns-proxy 'amardns_2'
    option listen_addr '127.0.0.1'
    option listen_port '5054'
    option user 'nobody'
    option group 'nogroup'
    option bootstrap_dns '149.112.112.112,8.8.8.8'
    option resolver_url 'https://<your-domain>/dns-query?client=router_secondary'
```

### Android (Private DNS / DoT)
- Navigate to: **Settings** $\rightarrow$ **Network & internet** $\rightarrow$ **Private DNS**.
- Select **Private DNS provider hostname** and enter: `<your-domain>`

### Apple iOS / macOS (DoH Profile)
- Configure Encrypted DNS via configuration profile targeting: `https://<your-domain>/dns-query`

---

## REST API Endpoints Reference

All endpoints support authentication via `X-Master-Key` / `Authorization: Bearer <token>` headers or via `{key}` path parameter:

| Endpoint | Method | Role | Description |
| :--- | :--- | :--- | :--- |
| `/dns-query` | `GET`, `POST` | Public / Private | Standard DoH wireformat query (RFC 8484). |
| `/resolve` | `GET` | Public / Private | RFC 8427 DoH JSON query endpoint. |
| `/` or `/{key}` | `GET` | Public / View / Admin | Glassmorphic telemetry dashboard & console. |
| `/health` | `GET` | Public | Zero-allocation health status check. |
| `/metrics` | `GET` | Admin | Prometheus metrics exposition. |
| `/robots.txt`, `/sitemap.xml` | `GET` | Public | Dynamic robots and sitemap generation. |
| `/manifest.json`, `/site.webmanifest`| `GET` | Public | Progressive Web App (PWA) web manifests. |
| `/help`, `/docs`, `/security`, `/privacy`, `/terms` | `GET` | Public | Documentation and policy pages. |
| `/api/status`, `/api/status/{key}` | `GET` | View / Admin | Real-time system telemetry and node diagnostics. |
| `/api/intelligence`, `/api/intelligence/{key}` | `GET` | View / Admin | Threat feeds, Bloom filter metrics, and domain IQ. |
| `/api/logs`, `/api/logs/{key}` | `GET` | View / Admin | Query log history with filtering and pagination. |
| `/api/logs/stream`, `/api/logs/stream/{key}` | `GET` | View / Admin | Real-time Server-Sent Events (SSE) log stream. |
| `/api/passive-dns`, `/api/passive-dns/{key}` | `GET` | View / Admin | Passive DNS resolution history. |
| `/api/passive-dns/drifts`, `/api/passive-dns/drifts/{key}` | `GET` | View / Admin | IP drift anomaly detection. |
| `/api/canary`, `/api/canary/{key}` | `GET` | View / Admin | DNS canary domain intrusion detection. |
| `/api/cache/stats`, `/api/cache/stats/{key}` | `GET` | View / Admin | AeroCache metrics and zstd compression savings. |
| `/api/ttl/volatile`, `/api/ttl/volatile/{key}` | `GET` | View / Admin | Volatile TTL domain tracking. |
| `/api/blocklist`, `/api/blocklist/{key}` | `GET`, `POST`, `DELETE` | Admin | Query, add, or remove custom blocklist rules. |
| `/api/blocklist/clear`, `/api/blocklist/clear/{key}` | `POST` | Admin | Purge all custom blocklist rules. |
| `/api/whitelist`, `/api/whitelist/{key}` | `GET`, `POST`, `DELETE` | Admin | Query, add, or remove custom whitelist rules. |
| `/api/whitelist/clear`, `/api/whitelist/clear/{key}` | `POST` | Admin | Purge all custom whitelist rules. |
| `/api/common`, `/api/common/{key}` | `GET`, `POST`, `DELETE` | Admin | Query, add, or remove common trusted domains. |
| `/api/common/clear`, `/api/common/clear/{key}` | `POST` | Admin | Purge all common trusted domains. |
| `/api/auto-block`, `/api/auto-block/{key}` | `POST`, `DELETE` | Admin | Add or delete automated heuristic block rules. |
| `/api/schedule`, `/api/schedule/{id}`, `/api/schedule/{id}/{key}` | `GET`, `POST`, `DELETE` | Admin | Manage scheduled time-based blocking rules. |
| `/api/heatmap/top`, `/api/heatmap/top/{key}` | `GET` | View / Admin | Top queried and blocked domains heatmap. |
| `/api/heatmap/lookup`, `/api/heatmap/lookup/{key}` | `GET` | View / Admin | Domain frequency lookup in threat heatmap. |
| `/api/dga-test`, `/api/dga-test/{key}` | `POST` | View / Admin | Test domain against Shannon entropy & Markov DGA model. |
| `/api/settings/blocking`, `/api/settings/blocking/{key}` | `GET`, `POST` | Admin | Inspect or set blocking mode (`active` / `deactive`). |
| `/api/settings/dns-mode`, `/api/settings/dns-mode/{key}` | `GET`, `POST` | Admin | Inspect or set server access mode (`public` / `private`). |
| `/api/settings/ttl-guard`, `/api/settings/ttl-guard/{key}` | `GET`, `POST` | Admin | Inspect or set TTL guard boundaries (min/max). |
| `/api/upstreams/ranked`, `/api/upstreams/ranked/{key}` | `GET` | View / Admin | Inspect EWMA-ranked upstream resolvers. |
| `/api/upstreams/sync`, `/api/upstreams/sync/{key}` | `POST` | Admin | Trigger immediate upstream health probe and ranking. |
| `/api/reset-cb`, `/api/reset-cb/{key}` | `POST` | Admin | Reset tripped circuit breakers to nominal state. |
| `/api/self-heal`, `/api/self-heal/{key}` | `DELETE` | Admin | Clear self-healing statistics. |
| `/api/incident`, `/api/incident/{key}` | `DELETE` | Admin | Clear incident history. |
| `/api/nuclear-wipe`, `/api/nuclear-wipe/{key}` | `POST` | Admin | Erases application state and restarts with the deployment settings. The reset targets the local process and reachable running Fly peers. |
| `/api/nuke-token`, `/api/nuke-token/{key}` | `GET` | Admin | Generates a single-use factory reset token valid for five minutes. |
| `/api/token`, `/api/token/{key}` | `GET` | Admin | Generate HMAC-signed view-only access token. |
| `/api/ai/brain`, `/api/ai/brain/{key}` | `GET` | View / Admin | Inspect 8D neural network weights and telemetry. |
| `/api/ai/export`, `/api/ai/export/{key}` | `GET` | Admin | Export trained neural weights JSON. |
| `/api/ai/import`, `/api/ai/import/{key}` | `POST` | Admin | Import pre-trained neural weights JSON. |
| `/api/ai/prune`, `/api/ai/prune/{key}` | `POST` | Admin | Prune stale neural weights and domain counters. |
| `/api/console/commands`, `/api/console/commands/{key}` | `GET` | Admin | List available interactive console commands. |
| `/api/console/exec`, `/api/console/exec/{key}` | `POST` | Admin | Execute administrative console command. |
| `/api/system/update/check`, `/api/system/update/check/{key}` | `GET` | View / Admin | Query GitHub Releases for binary update availability. |
| `/api/system/update/releases`, `/api/system/update/releases/{key}` | `GET` | View / Admin | List all published releases, tags, dates, and binary availability. |
| `/api/system/update`, `/api/system/update/{key}` | `POST` | Admin | Hot-deploy verified static binary to `/amardns` (latest or target tag). |
| `/api/system/rollback`, `/api/system/rollback/{key}` | `POST` | Admin | Rotate active binary to `/amardns-<ver>` and restore `/amardns.bak`. |
| `/api/system/software`, `/api/system/software/{key}` | `GET` | View / Admin | List on-disk software binaries, versions, sizes, and relative age. |
| `/api/system/software/remove`, `/api/system/software/remove/{key}` | `POST` | Admin | Remove binary archive or backup (watchdog auto-recovers `/amardns`). |
| `/api/system/software/prune`, `/api/system/software/prune/{key}` | `POST` | Admin | Purge archived `/amardns-*` binaries to free storage. |

---

## Testing & Verification

AmarDNS includes an exhaustive unit and integration test suite covering RFC 1035 wire parsing, S/MIME PKCS#7 verification, DNSSEC validation, rate limiting, and singleflight deduplication:

```bash
# Execute test suite (180 unit and integration tests)
cargo test --all-targets

# Execute strict linter verification
cargo clippy --all-targets -- -D warnings

# Execute LLVM libFuzzer suites locally (nightly)
cargo +nightly fuzz run fuzz_dns_parser -- -max_total_time=600
cargo +nightly fuzz run fuzz_dnssec -- -max_total_time=600
cargo +nightly fuzz run fuzz_bloom -- -max_total_time=600
```

Continuous fuzzing runs automatically in [GitHub Actions](.github/workflows/fuzz.yml) on every schedule, pull request, and manual dispatch with seeded corpora and artifact crash reporters.

---

## Security Policy

For security policy information and reporting vulnerabilities, please consult [SECURITY.md](SECURITY.md).

---

## License

AmarDNS is licensed under the **Apache License, Version 2.0**. See the [LICENSE](LICENSE) file for complete details.

```
Copyright 2026 Abir (https://github.com/0abir)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
