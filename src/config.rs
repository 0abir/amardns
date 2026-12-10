use std::env;

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Config {
    pub port: u16,
    pub dot_port: u16,
    pub host: String,
    pub udp_host: String,
    pub db_path: String,
    pub log_level: String,
    pub dns_master_key: String,
    pub dns_token_secret: String,
    pub dns_access_mode: String, // "public" or "private"
    pub upstream_cron: String,
    pub upstream_tz: String,
    pub safe_browsing_keys: Vec<String>,

    pub custom_domains: Vec<String>,
    pub platform_domain: bool,
    pub shield_fly_dev: bool,
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    pub tls_enabled: bool,
    pub trusted_proxies: Vec<ipnet::IpNet>,
    pub trusted_client_ip_header: http::HeaderName,

    pub plain53_enabled: bool,
    pub plain53_host: String,
    pub plain53_udp_host: String,
    pub total_mem_cap: f64,
    pub base_mem: f64,
    pub doq_enabled: bool,
    pub doq_port: u16,
    pub doh3_enabled: bool,
    pub doh3_port: u16,
    pub rfc1035_8bit_labels: bool,
}

/// Invalid explicit values are reported by startup validation.
fn parse_port(var: &str, default: u16) -> u16 {
    env::var(var)
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .unwrap_or(default)
}

const TOTAL_MEMORY_VARS: &[&str] = &["TOTAL_MEM_CAP", "TOTAL_CAP_MB", "MAX_RAM_MB"];
const BASE_MEMORY_VARS: &[&str] = &["BASE_MEM", "BASE_MEM_MB", "BASELINE_RAM_MB"];

fn memory_setting(
    names: &[&str],
    range: std::ops::RangeInclusive<f64>,
    default: f64,
) -> Result<f64, String> {
    let Some((name, value)) = names
        .iter()
        .find_map(|name| env::var(name).ok().map(|value| (name, value)))
    else {
        return Ok(default);
    };
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| range.contains(value))
        .ok_or_else(|| {
            format!(
                "{name} must be in the range {}..={} MiB",
                range.start(),
                range.end()
            )
        })
}

fn parse_domain_list(var_names: &[&str]) -> Vec<String> {
    for name in var_names {
        if let Ok(val) = env::var(name) {
            let list: Vec<String> = val
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if !list.is_empty() {
                return list;
            }
        }
    }
    Vec::new()
}

fn parse_trusted_proxies() -> Result<Vec<ipnet::IpNet>, String> {
    let value = env::var("TRUSTED_PROXY_CIDRS").unwrap_or_default();
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|net| {
            net.parse::<ipnet::IpNet>()
                .or_else(|_| net.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| "TRUSTED_PROXY_CIDRS contains an invalid IP or network".to_string())
        })
        .collect()
}

fn trusted_client_ip_header() -> Result<http::HeaderName, String> {
    let value = env::var("TRUSTED_CLIENT_IP_HEADER").unwrap_or_else(|_| "fly-client-ip".into());
    value
        .trim()
        .parse()
        .map_err(|_| "TRUSTED_CLIENT_IP_HEADER is invalid".into())
}

/// Check the requested transport mode without requiring any deployment credentials.
pub fn validate_hybrid_tls() -> Result<(), &'static str> {
    match env::var("HYBRID_TLS") {
        Err(env::VarError::NotPresent) => Ok(()),
        Ok(value) if value == "0" || value.eq_ignore_ascii_case("false") => Ok(()),
        Ok(value) if value == "1" || value.eq_ignore_ascii_case("true") => {
            if cfg!(feature = "hybrid-tls") {
                Ok(())
            } else {
                Err("HYBRID_TLS requires a binary built with the hybrid-tls feature")
            }
        }
        _ => Err("HYBRID_TLS must be true, false, 1, or 0"),
    }
}

impl Config {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            db_path: ":memory:".into(),
            ..Self::from_env()
        }
    }

    pub fn from_env() -> Self {
        let sb_env = env::var("SAFE_BROWSING_KEYS")
            .or_else(|_| env::var("SAFE_BROWSING_KEY"))
            .unwrap_or_default();
        let safe_browsing_keys: Vec<String> = sb_env
            .split(',')
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();

        let custom_domains = parse_domain_list(&["CUSTOM_DOMAINS", "ALLOWED_DOMAINS"]);
        let has_custom_domains = !custom_domains.is_empty();

        // PLATFORM_DOMAIN controls access via platform domain (*.fly.dev). Defaults to true.
        // If no custom domain is defined, PLATFORM_DOMAIN is automatically overridden to true.
        let mut platform_domain = env::var("PLATFORM_DOMAIN")
            .or_else(|_| env::var("ALLOW_PLATFORM_DOMAIN"))
            .ok()
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .or_else(|| {
                env::var("SHIELD_FLY_DEV")
                    .or_else(|_| env::var("HIDE_FLY_DEV"))
                    .ok()
                    .map(|v| !(v.eq_ignore_ascii_case("true") || v == "1"))
            })
            .unwrap_or(true);

        if !has_custom_domains {
            platform_domain = true;
        }

        let shield_fly_dev = !platform_domain;

        let port = parse_port("PORT", 443);
        let dot_port = parse_port("DOT_PORT", 853);

        let tls_cert_path = env::var("TLS_CERT_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let tls_key_path = env::var("TLS_KEY_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let tls_enabled = env::var("TLS_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let udp_host = env::var("UDP_HOST").unwrap_or_else(|_| host.clone());
        let plain53_host = env::var("PLAIN53_HOST").unwrap_or_else(|_| "::".to_string());
        let plain53_udp_host = env::var("PLAIN53_UDP_HOST").unwrap_or_else(|_| "::".to_string());

        let total_mem_cap =
            memory_setting(TOTAL_MEMORY_VARS, 50.0..=16384.0, 200.0).unwrap_or(200.0);
        let base_mem = memory_setting(BASE_MEMORY_VARS, 0.0..=8192.0, 40.0).unwrap_or(40.0);

        let doq_port = parse_port("DOQ_PORT", dot_port);
        let doq_enabled = env::var("DOQ_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(true);

        let doh3_port = parse_port("DOH3_PORT", port);
        let doh3_enabled = env::var("DOH3_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(true);

        Self {
            port,
            dot_port,
            host,
            udp_host,
            db_path: env::var("DB_PATH").unwrap_or_else(|_| "/data/amardns.wal".to_string()),
            log_level: env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),
            dns_master_key: env::var("DNS_MASTER_KEY").unwrap_or_default(),
            dns_token_secret: env::var("DNS_TOKEN_SECRET").unwrap_or_default(),
            dns_access_mode: env::var("DNS_ACCESS_MODE").unwrap_or_else(|_| "public".to_string()),
            upstream_cron: env::var("UPSTREAM_CRON").unwrap_or_else(|_| "0 0 * * *".to_string()),
            upstream_tz: env::var("UPSTREAM_TZ").unwrap_or_else(|_| "Asia/Dhaka".to_string()),
            safe_browsing_keys,

            custom_domains,
            platform_domain,
            shield_fly_dev,
            tls_cert_path,
            tls_key_path,
            tls_enabled,
            trusted_proxies: parse_trusted_proxies().unwrap_or_default(),
            trusted_client_ip_header: trusted_client_ip_header()
                .unwrap_or_else(|_| http::HeaderName::from_static("fly-client-ip")),

            plain53_enabled: env::var("PLAIN53_ENABLED")
                .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                .unwrap_or(false),
            plain53_host,
            plain53_udp_host,
            total_mem_cap,
            base_mem,
            doq_enabled,
            doq_port,
            doh3_enabled,
            doh3_port,
            rfc1035_8bit_labels: env::var("RFC1035_8BIT_LABELS")
                .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                .unwrap_or(true),
        }
    }

    /// Validate the configuration and return a list of human-readable
    /// diagnostic strings.  Each string is prefixed with either `"ERROR:"` or
    /// `"WARNING:"` so callers can distinguish severity.
    pub fn validate(&self) -> Vec<String> {
        let mut issues: Vec<String> = Vec::new();
        for result in [
            memory_setting(TOTAL_MEMORY_VARS, 50.0..=16384.0, 200.0),
            memory_setting(BASE_MEMORY_VARS, 0.0..=8192.0, 40.0),
        ] {
            if let Err(error) = result {
                issues.push(format!("ERROR: {error}"));
            }
        }
        if self.base_mem >= self.total_mem_cap {
            issues.push("ERROR: BASE_MEM must be smaller than TOTAL_MEM_CAP.".into());
        }
        if let Err(error) = parse_trusted_proxies() {
            issues.push(format!("ERROR: {error}"));
        }
        if let Err(error) = trusted_client_ip_header() {
            issues.push(format!("ERROR: {error}"));
        }
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            issues
                .push("ERROR: TLS_CERT_PATH and TLS_KEY_PATH must be configured together.".into());
        }

        for var in ["PORT", "DOT_PORT", "DOQ_PORT", "DOH3_PORT"] {
            if let Ok(raw) = env::var(var)
                && !raw.trim().parse::<u16>().is_ok_and(|port| port != 0)
            {
                issues.push(format!("ERROR: {var} must be in the range 1-65535."));
            }
        }
        for var in [
            "TLS_ENABLED",
            "PLAIN53_ENABLED",
            "DOQ_ENABLED",
            "DOH3_ENABLED",
        ] {
            if let Ok(value) = env::var(var)
                && !matches!(
                    value.to_ascii_lowercase().as_str(),
                    "false" | "0" | "true" | "1"
                )
            {
                issues.push(format!("ERROR: {var} must be true, false, 1, or 0."));
            }
        }
        if let Err(error) = validate_hybrid_tls() {
            issues.push(format!("ERROR: {error}"));
        }

        // ── DNS_MASTER_KEY ──────────────────────────────────────────────────
        if self.dns_master_key.trim().is_empty() {
            issues.push(
                "ERROR: DNS_MASTER_KEY is not set. The server cannot authenticate administrative requests.".to_string(),
            );
        } else if self.dns_master_key.trim().starts_with("CHANGE_ME") {
            issues.push(
                "ERROR: DNS_MASTER_KEY starts with 'CHANGE_ME'. Please set a strong, unique master key.".to_string(),
            );
        } else if self.dns_master_key.len() < 16 {
            issues.push(
                "WARNING: DNS_MASTER_KEY is shorter than 16 characters. Use a longer key for adequate security.".to_string(),
            );
        }

        // ── DNS_TOKEN_SECRET ────────────────────────────────────────────────
        if self.dns_token_secret.is_empty() {
            issues.push(
                "WARNING: DNS_TOKEN_SECRET is not set. View tokens (JWT signing) will not work."
                    .to_string(),
            );
        } else if self.dns_token_secret.starts_with("CHANGE_ME") {
            issues.push(
                "WARNING: DNS_TOKEN_SECRET starts with 'CHANGE_ME'. Please set a strong, unique token secret.".to_string(),
            );
        } else if self.dns_token_secret.len() < 32 {
            issues.push(
                "WARNING: DNS_TOKEN_SECRET is shorter than 32 characters. Secrets under 32 bytes provide insufficient HMAC-SHA256 security.".to_string(),
            );
        }

        // ── DNS_ACCESS_MODE ─────────────────────────────────────────────────
        let mode = self.dns_access_mode.trim();
        if !mode.eq_ignore_ascii_case("public") && !mode.eq_ignore_ascii_case("private") {
            issues.push(format!(
                "ERROR: DNS_ACCESS_MODE value '{}' is not recognised. Expected 'public' or 'private'.",
                mode
            ));
        }

        // ── LOG_LEVEL ───────────────────────────────────────────────────────
        const VALID_LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];
        if !VALID_LOG_LEVELS.contains(&self.log_level.to_lowercase().as_str()) {
            issues.push(format!(
                "WARNING: LOG_LEVEL value '{}' is not one of the recognised levels (error, warn, info, debug, trace).",
                self.log_level
            ));
        }

        if self.tls_enabled && self.get_effective_tls_paths().is_none() {
            issues.push("ERROR: TLS_ENABLED requires a certificate and private key. Set TLS_CERT_PATH and TLS_KEY_PATH.".into());
        }

        issues
    }

    /// Bound concurrent clients per listener in proportion to the configured memory budget.
    pub fn connection_limit(&self) -> usize {
        (self.total_mem_cap as usize / 4).clamp(12, 256)
    }

    pub fn is_trusted_proxy(&self, ip: std::net::IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.trusted_proxies.iter().any(|net| net.contains(&ip))
    }

    pub fn forwarded_client_ip(
        &self,
        headers: &http::HeaderMap,
        peer: std::net::SocketAddr,
    ) -> std::net::IpAddr {
        let peer = peer.ip().to_canonical();
        if !self.is_trusted_proxy(peer) {
            return peer;
        }
        let mut forwarded = headers.get_all(&self.trusted_client_ip_header).iter();
        let Some(value) = forwarded.next().and_then(|v| v.to_str().ok()) else {
            return peer;
        };
        if forwarded.next().is_some() {
            return peer;
        }
        if self.trusted_client_ip_header.as_str() == "x-forwarded-for" {
            let mut current = peer;
            for hop in value.rsplit(',') {
                if !self.is_trusted_proxy(current) {
                    break;
                }
                let Ok(addr) = hop.trim().parse::<std::net::IpAddr>() else {
                    return peer;
                };
                current = addr.to_canonical();
            }
            return current;
        }
        value
            .trim()
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_canonical())
            .unwrap_or(peer)
    }

    /// Returns `true` when the server is configured for private (authenticated)
    /// access only.
    pub fn access_mode_is_private(&self) -> bool {
        !self.dns_access_mode.trim().eq_ignore_ascii_case("public")
    }

    /// Verifies if an incoming HTTP Host header is allowed under custom domain & shield policies.
    pub fn is_host_allowed(&self, host_header: Option<&str>) -> bool {
        let raw = match host_header {
            Some(h) => h.trim(),
            None => return true,
        };
        // Strip port properly, handling IPv6 bracketed hosts like [::1]:443 or [fdaa::1]:443
        let host = if let Some(stripped) = raw.strip_prefix('[') {
            if let Some(end_bracket) = stripped.find(']') {
                &stripped[..end_bracket]
            } else {
                raw
            }
        } else {
            raw.split(':').next().unwrap_or(raw)
        }
        .trim()
        .to_ascii_lowercase();

        // Allow internal health checks, loopback, and peer traffic
        if host.is_empty()
            || host == "localhost"
            || host == "127.0.0.1"
            || host == "::1"
            || host.ends_with(".internal")
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            return true;
        }
        // Check platform domain access (*.fly.dev)
        if host.ends_with(".fly.dev") {
            return self.platform_domain;
        }
        // If specific custom domains are defined, enforce them
        if !self.custom_domains.is_empty() {
            return self.custom_domains.iter().any(|d| d == &host);
        }
        self.platform_domain
    }

    /// Returns `true` when native TLS termination is configured and enabled.
    pub fn is_tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    /// Returns the effective TLS certificate and private key file paths if available on disk.
    pub fn get_effective_tls_paths(&self) -> Option<(String, String)> {
        // 1. Check explicitly configured paths
        if let (Some(cert), Some(key)) = (&self.tls_cert_path, &self.tls_key_path) {
            return Some((cert.clone(), key.clone()));
        }
        // 2. Check /data/ persistent mount
        if std::path::Path::new("/data/cert.pem").exists()
            || std::path::Path::new("/data/key.pem").exists()
        {
            return Some(("/data/cert.pem".to_string(), "/data/key.pem".to_string()));
        }
        if std::path::Path::new("/certs/cert.pem").exists()
            || std::path::Path::new("/certs/key.pem").exists()
        {
            return Some(("/certs/cert.pem".to_string(), "/certs/key.pem".to_string()));
        }
        // 3. Check local root directory
        if std::path::Path::new("cert.pem").exists() || std::path::Path::new("key.pem").exists() {
            return Some(("cert.pem".to_string(), "key.pem".to_string()));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_ip_requires_configured_peer_and_header() {
        let mut config = Config::for_test();
        config.trusted_proxies = vec!["10.12.0.0/24".parse().unwrap()];
        let proxy: std::net::SocketAddr = "10.12.0.1:1234".parse().unwrap();
        let client: std::net::SocketAddr = "192.0.2.123:99".parse().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert("fly-client-ip", "192.0.2.123".parse().unwrap());
        assert_eq!(config.forwarded_client_ip(&headers, proxy), client.ip());
        assert_eq!(config.forwarded_client_ip(&headers, client), client.ip());
        config.trusted_client_ip_header = http::HeaderName::from_static("x-forwarded-for");
        headers.insert(
            "x-forwarded-for",
            "203.0.113.9, 192.0.2.123, 10.12.0.2".parse().unwrap(),
        );
        assert_eq!(config.forwarded_client_ip(&headers, proxy), client.ip());
        headers.append("x-forwarded-for", "10.12.0.2".parse().unwrap());
        assert_eq!(config.forwarded_client_ip(&headers, proxy), proxy.ip());
    }

    #[test]
    fn test_is_host_allowed_shield_fly_dev() {
        let mut cfg = Config::from_env();
        cfg.custom_domains = vec![
            "custom1.example.com".to_string(),
            "custom2.example.com".to_string(),
            "custom3.example.com".to_string(),
        ];
        cfg.platform_domain = false;
        cfg.shield_fly_dev = true;

        assert!(cfg.is_host_allowed(Some("custom1.example.com")));
        assert!(cfg.is_host_allowed(Some("custom1.example.com:443")));
        assert!(cfg.is_host_allowed(Some("custom2.example.com")));
        assert!(cfg.is_host_allowed(Some("custom3.example.com")));
        assert!(cfg.is_host_allowed(Some("localhost:8443")));
        assert!(cfg.is_host_allowed(Some("127.0.0.1:8443")));
        assert!(cfg.is_host_allowed(Some("[::1]:8443")));
        assert!(cfg.is_host_allowed(Some("[fdaa:8b:56f6:a7b:188:10cc:4b65:2]:443")));
        assert!(cfg.is_host_allowed(Some("amardns.internal:8080")));
        assert!(cfg.is_host_allowed(Some("sin.amardns.internal:443")));

        // Block .fly.dev when platform_domain is false
        assert!(!cfg.is_host_allowed(Some("amardns.fly.dev")));
        assert!(!cfg.is_host_allowed(Some("random-scanner.fly.dev:443")));
        assert!(!cfg.is_host_allowed(Some("unauthorized-domain.com")));
    }

    #[test]
    fn test_platform_domain_allowed() {
        let mut cfg = Config::from_env();
        cfg.custom_domains = vec!["custom1.example.com".to_string()];
        cfg.platform_domain = true;
        cfg.shield_fly_dev = false;

        assert!(cfg.is_host_allowed(Some("custom1.example.com")));
        assert!(cfg.is_host_allowed(Some("amardns.fly.dev")));
        assert!(!cfg.is_host_allowed(Some("unauthorized.com")));
    }

    #[test]
    fn test_platform_domain_override_when_no_custom_domains() {
        let mut cfg = Config::from_env();
        cfg.custom_domains = vec![];
        cfg.platform_domain = true; // overridden when empty

        assert!(cfg.is_host_allowed(Some("amardns.fly.dev")));
        assert!(cfg.is_host_allowed(Some("localhost")));
    }

    #[test]
    fn test_config_tls_disabled_by_default() {
        let mut cfg = Config::from_env();
        cfg.tls_cert_path = None;
        cfg.tls_key_path = None;
        cfg.tls_enabled = false;
        assert!(!cfg.is_tls_enabled());
    }

    #[test]
    fn test_config_tls_enabled_with_paths() {
        let mut cfg = Config::from_env();
        cfg.tls_cert_path = Some("/etc/ssl/certs/amardns.pem".to_string());
        cfg.tls_key_path = Some("/etc/ssl/private/amardns.key".to_string());
        cfg.tls_enabled = true;
        assert!(cfg.is_tls_enabled());
    }

    #[test]
    fn test_config_tls_validation_missing_paths() {
        let mut cfg = Config::from_env();
        cfg.dns_master_key = "strong_test_master_key_12345".to_string();
        cfg.dns_token_secret = "strong_test_token_secret_0123456789_abcdef".to_string();
        cfg.tls_enabled = true;
        cfg.tls_cert_path = None;
        cfg.tls_key_path = None;

        let issues = cfg.validate();
        assert!(issues.iter().any(|i| i.contains("TLS_CERT_PATH")));
        assert!(issues.iter().any(|i| i.contains("TLS_KEY_PATH")));
    }

    #[test]
    fn test_config_ports_and_udp_host() {
        let cfg = Config::from_env();
        assert_eq!(cfg.port, 443);
        assert_eq!(cfg.dot_port, 853);
        assert_eq!(cfg.doq_port, 853);
        assert_eq!(cfg.doh3_port, 443);
        assert!(cfg.doq_enabled);
        assert!(cfg.doh3_enabled);
        assert!(!cfg.udp_host.is_empty());
    }
}
