pub mod ai;
pub mod console;
pub mod rules;
pub mod status;
pub mod system;

use axum::{Router, http::HeaderMap};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::state::AppState;

#[derive(Deserialize, Debug, Clone)]
#[allow(dead_code)]
pub struct DnsQueryParam {
    pub dns: Option<String>,
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub qtype: Option<String>,
    pub cd: Option<bool>,
    #[serde(rename = "do", alias = "do_bit")]
    pub do_bit: Option<bool>,
    pub device: Option<String>,
    pub client: Option<String>,
    pub key: Option<String>,
    pub token: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DomainReq {
    pub domain: Option<String>,
    pub domains: Option<Vec<String>>,
    #[allow(dead_code)]
    pub reason: Option<String>,
    #[allow(dead_code)]
    pub source: Option<String>,
    #[allow(dead_code)]
    pub ttl: Option<u32>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct BoolSetting {
    pub enabled: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ModeSetting {
    pub mode: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct NuclearWipeReq {
    pub confirm: Option<String>,
    #[serde(rename = "nukeToken")]
    pub nuke_token: Option<String>,
}

/// Sends to the running machines advertised by the Fly private network and waits for acknowledgements.
pub async fn broadcast_peer_sync(
    headers: &HeaderMap,
    config: &crate::config::Config,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<usize, String> {
    if headers.get("x-peer-sync").is_some_and(|value| value == "1") {
        return Ok(0);
    }
    let Ok(app) = std::env::var("FLY_APP_NAME") else {
        return Ok(0);
    };
    let own_ip = std::env::var("FLY_PRIVATE_IP")
        .ok()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .ok_or("Cannot identify this Fly Machine's private IP")?;
    let mesh = format!("{app}.internal");
    let addresses = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::lookup_host((mesh.as_str(), config.port)),
    )
    .await
    .map_err(|_| "Peer discovery timed out")?
    .map_err(|_| "Peer discovery failed")?;
    let mut peers = std::collections::HashSet::new();
    for addr in addresses {
        if let std::net::IpAddr::V6(ip) = addr.ip()
            && ip.is_unique_local()
            && addr.ip() != own_ip
        {
            peers.insert(addr);
        }
    }
    let total = peers.len();
    if total == 0 {
        return Ok(0);
    }
    let hostname = config
        .custom_domains
        .first()
        .cloned()
        .unwrap_or_else(|| format!("{app}.fly.dev"));
    let tls = config.is_tls_enabled();
    let mut tasks = tokio::task::JoinSet::new();
    let mut failures = 0;
    for addr in peers {
        if tasks.len() == 8 && !matches!(tasks.join_next().await, Some(Ok(true))) {
            failures += 1;
        }
        let builder = crate::http_client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(4));
        // Pin the authenticated peer connection to its discovered private address; keep SNI
        // and Host equal to the certificate name when the application terminates TLS.
        let (builder, url) = if tls {
            (
                builder.resolve(&hostname, addr),
                format!("https://{hostname}:{}{path}", addr.port()),
            )
        } else {
            (builder, format!("http://{addr}{path}"))
        };
        let client = builder
            .build()
            .map_err(|_| "Could not configure peer HTTP client")?;
        let mut request = client
            .request(method.clone(), url)
            .header("x-peer-sync", "1")
            .bearer_auth(&config.dns_master_key);
        if let Some(value) = &body {
            request = request.json(value);
        }
        tasks.spawn(async move {
            request
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
        });
    }
    while let Some(result) = tasks.join_next().await {
        if !matches!(result, Ok(true)) {
            failures += 1;
        }
    }
    if failures == 0 {
        Ok(total)
    } else {
        Err(format!(
            "{failures} of {total} running peers did not acknowledge the change"
        ))
    }
}

/// Aggregates all REST API subrouters.
pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(status::routes())
        .merge(rules::routes())
        .merge(ai::routes())
        .merge(system::routes())
        .merge(console::routes())
}
