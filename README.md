# AmarDNS v1.0.45

**Autonomous Zero-GC Edge DNS Security Gateway & Threat Intelligence Engine in Rust**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://www.rust-lang.org/)
[![Security Policy](https://img.shields.io/badge/Security-Policy_Active-brightgreen.svg)](SECURITY.md)
[![Security Audit](https://github.com/0abir/amardns/actions/workflows/security-audit.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/security-audit.yml)
[![Fuzzing](https://github.com/0abir/amardns/actions/workflows/fuzz.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/fuzz.yml)
[![Docker](https://github.com/0abir/amardns/actions/workflows/build-and-publish.yml/badge.svg)](https://github.com/0abir/amardns/actions/workflows/build-and-publish.yml)

---

## Overview

AmarDNS is a DNS forwarding server written in Rust. It serves plain UDP and TCP DNS, DoH, DoT, DoH3 and DoQ. It can apply local rules and downloaded threat feeds, cache responses and hedge requests across HTTPS upstream resolvers.

## Public Edge Endpoints

Available endpoints depend on the configured listeners and the ports your host routes to them.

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

## Resolution and DNSSEC

The wire and JSON endpoints share the same lookup pipeline. The server checks local policy, looks up eligible cached responses and forwards misses to a ranked set of HTTPS resolvers. A recent whitelist hit is an observation. The dashboard labels it saved from blocking only when a blocking rule matched.

AmarDNS uses a **forwarding trust model** for DNSSEC. By default it clears the authenticated-data (AD) flag. To accept a validating resolver's decision, set `DNSSEC_TRUSTED_UPSTREAMS` to the exact HTTPS endpoint URLs you operate or trust, separated by commas. Choose upstreams that validate DNSSEC. AmarDNS also maintains an IANA root-anchor inventory. That inventory alone cannot establish authenticity for a DNS answer.

## Running locally

Set `DNS_MASTER_KEY` in your environment to a freshly generated secret. For a local loopback HTTP setup with unprivileged listener ports, run the following from the checkout.

```sh
export DNS_MASTER_KEY="$(openssl rand -hex 32)"
HOST=127.0.0.1 UDP_HOST=127.0.0.1 PORT=8080 DOT_PORT=8853 \
  PLAIN53_ENABLED=false DOH3_ENABLED=false DOQ_ENABLED=false \
  DB_PATH="$PWD/amardns.wal" cargo run --release --locked
```

Open `http://127.0.0.1:8080/` to sign in. Use `/live` for process liveness and `/ready` for readiness. Readiness requires usable upstream and policy state.

## Docker deployment

This native TLS example uses a PEM certificate chain and matching private key under `./tls`, a Docker volume for persisted state, and a kernel-enforced 200 MiB memory limit. Supply `DNS_MASTER_KEY` through your secret manager or shell environment. The certificate must cover the DNS name your clients use. Ensure the container user can read the mounted key.

```sh
docker run -d --name amardns --restart unless-stopped \
  --memory=200m --memory-swap=200m \
  -e DNS_MASTER_KEY -e TOTAL_MEM_CAP=200 -e TLS_ENABLED=true \
  -e TLS_CERT_PATH=/tls/fullchain.pem -e TLS_KEY_PATH=/tls/privkey.pem \
  -v "$PWD/tls:/tls:ro" -v amardns_data:/data \
  -p 53:53/udp -p 53:53/tcp -p 443:443/tcp -p 443:443/udp \
  -p 853:853/tcp -p 853:853/udp ghcr.io/0abir/amardns:latest
```

For a local image, run `docker build -t amardns:local .` and select that image in the command above. For an external TCP TLS terminator, set `TLS_ENABLED=false`, restrict the cleartext backend to that terminator, and configure its public certificates there. UDP services using QUIC need their own TLS termination. With native TLS, restart the service after replacing certificate files. The image disables dashboard binary replacement by default. Pull and redeploy the image to update an immutable container.

### Opt-in hybrid TLS

Build a native binary with `cargo build --release --locked --features hybrid-tls`, or build the Dockerfile, which includes the feature. Set `HYBRID_TLS=true` before starting the process to enable X25519MLKEM768. The default configuration uses classical key exchange. Compatible TLS 1.3 clients can negotiate the hybrid group on native DoH, DoT, DoH3 and DoQ. Classical clients can still connect. AmarDNS uses the same Rustls provider for its outbound HTTPS client. An external TLS terminator selects the group for its own client connections. Plain DNS on port 53 carries no TLS. Certificate authentication, DNSSEC and release signing use their existing schemes. [Rustls provider defaults](https://docs.rs/rustls/0.23.48/rustls/manual/_05_defaults/index.html) · [NIST ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)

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
| `HYBRID_TLS` | `false` | Opt in to hybrid TLS key exchange in a binary built with the `hybrid-tls` feature. |
| `DNSSEC_TRUSTED_UPSTREAMS` | *(empty)* | Exact comma-separated HTTPS endpoints trusted to report authenticated data. |
| `TRUSTED_PROXY_CIDRS` | *(empty)* | Explicit source networks allowed to forward client identity. Restrict these to trusted reverse proxies. The DoT PROXYv2 reader accepts up to 536 bytes of address and TLV data. |
| `TRUSTED_CLIENT_IP_HEADER` | `fly-client-ip` | Client address header written by your trusted proxy. |
| `TLS_CERT_PATH` | *(empty)* | Path to the native TLS certificate file (X.509 PEM). |
| `TLS_KEY_PATH` | *(empty)* | Path to the native TLS private key file (PKCS#8 PEM). |
| `AMARDNS_RELEASE_CDN` | `https://cdn.amardns.workers.dev` | Optional HTTPS base URL override for the release CDN. |

### Release CDN

AmarDNS requests GitHub first for release checks and standalone update downloads. On HTTP 403 or 429 it retries the same request through the AmarDNS release CDN. Set `AMARDNS_RELEASE_CDN` to override the fallback URL. The mirror should serve these paths relative to the configured base URL.

- `/releases/latest`, `/releases?per_page=100`, and `/releases/tags/<tag>` serve the corresponding GitHub Releases API JSON.
- `/download/<tag>/<filename>` serves the release binary, SHA-256 checksum, and Ed25519 signature. Preserve the original asset names and bytes.

The latest-release check and release list each reuse successful responses for five minutes and failed responses for one minute. A mirror can continue serving previously published releases during a GitHub API rate limit. Standalone installation requires a matching SHA-256 checksum and a valid Ed25519 release signature. Container deployments use image rollouts.

### Release signing

The release workflow signs both standalone binaries with the persistent Ed25519 key in the `AMARDNS_RELEASE_SIGNING_KEY` GitHub Actions secret. It checks both binaries against their published SHA-256 checksums and verifies the signatures against the embedded public key before publishing either signature. Keep the same key for subsequent releases so installed updaters can verify them.

Mutable installations keep the signed executable and its detached receipt in `/data` when that directory exists, with the filesystem root as the fallback. Rollback verifies each candidate before running its preflight. Persistent installations require the preflight to report `wal=2` so the replacement can read configured rules, schedules and access settings. To run an older signed build, restore a backup from before this storage upgrade into a separate deployment, or use `DB_PATH=:memory:` for an isolated test. Keep the current persistent volume for recovery. Immutable containers accept updates through image rollouts.

Installations that trust the previous public key need a one-time manual upgrade or container rollout to adopt the signing key introduced in v1.0.45.

The stable `v1.0.45` build at `76760b0` can display a suffixed Latest tag while leaving its automatic update button disabled. On a mutable installation, open the dashboard's release picker and select the signed `v1.0.45-ultimate` tag explicitly. Ultimate recognizes the version suffix and compares the published binary digest with the running one.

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
| `/api/ai/export`, `/api/ai/export/{key}` | `GET` | Admin | Export a model snapshot containing domain knowledge, Markov counts, transitions, neural weights and training counters. Configured policy is stored in the WAL. |
| `/api/ai/import`, `/api/ai/import/{key}` | `POST` | Admin | Import pre-trained neural weights JSON. |
| `/api/ai/prune`, `/api/ai/prune/{key}` | `POST` | Admin | Prune stale neural weights and domain counters. |
| `/api/console/commands`, `/api/console/commands/{key}` | `GET` | Admin | List available interactive console commands. |
| `/api/console/exec`, `/api/console/exec/{key}` | `POST` | Admin | Execute administrative console command. |
| `/api/system/update/check`, `/api/system/update/check/{key}` | `GET` | View / Admin | Query GitHub Releases for binary update availability. |
| `/api/system/update/releases`, `/api/system/update/releases/{key}` | `GET` | View / Admin | List all published releases, tags, dates, and binary availability. |
| `/api/system/update`, `/api/system/update/{key}` | `POST` | Admin | Hot-deploy verified static binary to `/amardns` (latest or target tag). |
| `/api/system/rollback`, `/api/system/rollback/{key}` | `POST` | Admin | Restore a signature-verified backup or archive on a mutable deployment. |
| `/api/system/software`, `/api/system/software/{key}` | `GET` | View / Admin | List on-disk software binaries, versions, sizes, and relative age. |
| `/api/system/software/remove`, `/api/system/software/remove/{key}` | `POST` | Admin | Remove binary archive or backup (watchdog auto-recovers `/amardns`). |
| `/api/system/software/prune`, `/api/system/software/prune/{key}` | `POST` | Admin | Purge archived `/amardns-*` binaries to free storage. |

---

## Testing & Verification

AmarDNS includes an exhaustive unit and integration test suite covering RFC 1035 wire parsing, S/MIME PKCS#7 verification, DNSSEC validation, rate limiting, and singleflight deduplication:

```bash
# Execute test suite
cargo test --locked --all-targets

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
