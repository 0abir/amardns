// src/server/doh3.rs
// Ultra-fast, zero-GC DNS-over-HTTP/3 (DoH3, RFC 9114 / RFC 8484) server engine for AmarDNS.
// Runs on UDP port 443 with ALPN "h3", delivering encrypted DNS resolution over QUIC streams
// with QPACK header compression and zero head-of-line blocking.

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, VarInt};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::dns::parser::build_servfail_response;
use crate::state::AppState;

const DOH3_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DOH3_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DOH3_MAX_QUERY_SIZE: usize = 4096;

/// Builds a Quinn ServerConfig from a Rustls ServerConfig with DoH3 transport tuning.
pub fn create_doh3_quinn_config(
    rustls_config: Arc<tokio_rustls::rustls::ServerConfig>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let quic_crypto = QuicServerConfig::try_from(rustls_config)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        VarInt::from_u32(DOH3_IDLE_TIMEOUT.as_millis() as u32).into(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(256));

    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

fn resolve_socket_addr(host: &str, port: u16) -> SocketAddr {
    use std::net::ToSocketAddrs;
    if let Ok(mut addrs) = format!("{}:{}", host, port).to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            return addr;
        }
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return SocketAddr::new(ip, port);
    }
    SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port)
}

/// Spawns the DoH3 (RFC 9114 / RFC 8484) listener on UDP port 443.
pub async fn start_doh3_server(
    state: Arc<AppState>,
    bind_host: &str,
    port: u16,
    rustls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let quinn_config = create_doh3_quinn_config(rustls_config)?;

    let bind_addr = resolve_socket_addr(bind_host, port);

    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;

    if bind_addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    let _ = socket.set_reuse_address(true);
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    let _ = socket.set_reuse_port(true);
    let _ = socket.set_recv_buffer_size(8 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(8 * 1024 * 1024);
    #[cfg(unix)]
    let _ = socket.set_tos_v4(0xB8);
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::from(bind_addr))?;

    let std_socket: std::net::UdpSocket = socket.into();
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn_config),
        std_socket,
        Arc::new(quinn::TokioRuntime),
    )?;

    info!(
        "[doh3] AmarDNS DoH3 server listening on udp://{} (RFC 9114, ALPN: h3)",
        bind_addr
    );
    let conn_limiter = Arc::new(tokio::sync::Semaphore::new(1024));

    loop {
        tokio::select! {
            incoming_conn = endpoint.accept() => {
                match incoming_conn {
                    Some(incoming) => {
                        let permit = match conn_limiter.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                warn!("[doh3] Max concurrent DoH3 connections (1024) reached; shedding incoming connection");
                                continue;
                            }
                        };
                        let state = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match incoming.await {
                                Ok(conn) => {
                                    handle_doh3_connection(state, conn).await;
                                }
                                Err(e) => {
                                    debug!("[doh3] Handshake failed: {}", e);
                                }
                            }
                        });
                    }
                    None => break,
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_ok() && *shutdown_rx.borrow() {
                    info!("[doh3] Shutting down DoH3 listener gracefully...");
                    endpoint.close(0u32.into(), b"server shutdown");
                    break;
                }
            }
        }
    }

    endpoint.wait_idle().await;
    info!("[doh3] DoH3 listener shutdown complete.");
    Ok(())
}

/// Handles an established QUIC connection using HTTP/3.
async fn handle_doh3_connection(state: Arc<AppState>, conn: quinn::Connection) {
    let client_ip = conn.remote_address().ip();

    if !state.check_rate_limit(client_ip, None) {
        conn.close(0x01u32.into(), b"rate limit exceeded");
        return;
    }

    let h3_conn = h3_quinn::Connection::new(conn);
    let mut server = match h3::server::Connection::new(h3_conn).await {
        Ok(s) => s,
        Err(e) => {
            debug!(
                "[doh3] H3 connection initialization error from {}: {}",
                client_ip, e
            );
            return;
        }
    };

    loop {
        match server.accept().await {
            Ok(Some(resolver)) => {
                let state_c = state.clone();
                tokio::spawn(async move {
                    let request = async {
                        match resolver.resolve_request().await {
                            Ok((req, stream)) => {
                                handle_doh3_request(state_c, req, stream, client_ip).await;
                            }
                            Err(error) => debug!("[doh3] Request read failed for {client_ip}: {error}"),
                        }
                    };
                    if tokio::time::timeout(DOH3_REQUEST_TIMEOUT, request).await.is_err() {
                        debug!("[doh3] Request timed out for {client_ip}");
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                debug!("[doh3] H3 accept stream error from {}: {}", client_ip, e);
                break;
            }
        }
    }
}

/// Handles an incoming HTTP/3 request for /dns-query or JSON API.
async fn handle_doh3_request<S>(
    state: Arc<AppState>,
    req: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    client_ip: std::net::IpAddr,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    let authority = req.uri().authority().map(|authority| authority.as_str());
    let host = authority.or_else(|| {
        req.headers().get(http::header::HOST).and_then(|value| value.to_str().ok())
    });
    if !state.config.is_host_allowed(host) {
        let mut response = http::Response::new(());
        *response.status_mut() = http::StatusCode::NOT_FOUND;
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return;
    }

    let path = req.uri().path();
    let method = req.method();

    // Check CORS OPTIONS request
    if method == http::Method::OPTIONS {
        if let Ok(resp) = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("access-control-allow-origin", "*")
            .header("access-control-allow-methods", "GET, POST, OPTIONS")
            .header("access-control-allow-headers", "content-type, accept")
            .header("access-control-max-age", "86400")
            .body(())
        {
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
        }
        return;
    }

    let is_dns_query = path == "/dns-query" || path == "/";

    if is_dns_query {
        let private = state.is_private_mode.load(std::sync::atomic::Ordering::Relaxed);
        if private
            && !crate::security::auth::check_auth(&state, None, req.headers(), "/dns-query")
                .is_view_or_admin()
        {
            let mut response = http::Response::new(());
            *response.status_mut() = http::StatusCode::FORBIDDEN;
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            return;
        }

        let query_wire = if method == http::Method::POST {
            let mut body = Vec::new();
            loop {
                match stream.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        if chunk.remaining() > DOH3_MAX_QUERY_SIZE - body.len() {
                            let mut response = http::Response::new(());
                            *response.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
                            let _ = stream.send_response(response).await;
                            let _ = stream.finish().await;
                            return;
                        }
                        let len = chunk.remaining();
                        body.extend_from_slice(&chunk.copy_to_bytes(len));
                    }
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            body
        } else if method == http::Method::GET {
            // Read ?dns= parameter
            let query_str = req.uri().query().unwrap_or("");
            let mut dns_b64 = None;
            for part in query_str.split('&') {
                if let Some(val) = part.strip_prefix("dns=") {
                    dns_b64 = Some(val);
                    break;
                }
            }
            if let Some(val) = dns_b64 {
                // Decode URL-safe base64
                crate::server::base64::b64url_decode(val).unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        if query_wire.is_empty() || query_wire.len() > DOH3_MAX_QUERY_SIZE {
            if let Ok(resp) = http::Response::builder()
                .status(http::StatusCode::BAD_REQUEST)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .body(())
            {
                let _ = stream.send_response(resp).await;
                let _ = stream
                    .send_data(Bytes::from("Invalid DNS query wire payload length\n"))
                    .await;
                let _ = stream.finish().await;
            }
            return;
        }

        // Process DNS query through unified pipeline
        let resp_bytes = if !state.check_rate_limit(client_ip, None) {
            build_servfail_response(&query_wire)
        } else {
            let (response, _, _, _) = crate::server::doh::process_dns_wire_packet_full(
                state.clone(),
                &query_wire,
                client_ip,
                None,
                "DoH3",
            )
            .await;
            response
        };

        if let Ok(resp) = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(
                http::header::CACHE_CONTROL,
                if private { "private, no-store" } else { "public, max-age=60" },
            )
            .header("access-control-allow-origin", "*")
            .body(())
        {
            if stream.send_response(resp).await.is_ok() {
                let _ = stream.send_data(Bytes::from(resp_bytes)).await;
                let _ = stream.finish().await;
            }
        }
    } else {
        // Fallback for non-DNS queries on HTTP/3 port
        if let Ok(resp) = http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(())
        {
            let _ = stream.send_response(resp).await;
            let _ = stream
                .send_data(Bytes::from("AmarDNS HTTP/3 Edge (RFC 9114)\n"))
                .await;
            let _ = stream.finish().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tls::DynamicCertResolver;

    #[test]
    fn test_create_doh3_quinn_config() {
        let resolver = Arc::new(
            DynamicCertResolver::from_self_signed(&["amardns.local".to_string()]).unwrap(),
        );
        let rustls_cfg = crate::server::tls::create_dynamic_doh3_server_config(resolver).unwrap();
        let quinn_cfg = create_doh3_quinn_config(rustls_cfg);
        assert!(quinn_cfg.is_ok());
    }

    #[test]
    fn test_doh3_decode_b64_url() {
        let original = b"hello dns wire packet";
        let encoded = "aGVsbG8gZG5zIHdpcmUgcGFja2V0";
        let decoded = crate::server::base64::b64url_decode(encoded).unwrap();
        assert_eq!(decoded, original);
    }
}
