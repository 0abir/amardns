// src/server/doh3.rs
// Ultra-fast, zero-GC DNS-over-HTTP/3 (DoH3, RFC 9114 / RFC 8484) server engine for AmarDNS.
// Runs on UDP port 443 with ALPN "h3", delivering encrypted DNS resolution over QUIC streams
// with QPACK header compression and zero head-of-line blocking.

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, VarInt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::state::AppState;
use tower_service::Service;

const DOH3_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DOH3_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DOH3_MAX_QUERY_SIZE: usize = u16::MAX as usize;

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
    transport.max_concurrent_bidi_streams(VarInt::from_u32(32));
    transport.stream_receive_window(VarInt::from_u32(65537));
    transport.receive_window(VarInt::from_u32(128 * 1024));
    transport.send_window(128 * 1024);
    transport.datagram_receive_buffer_size(None);
    server_config
        .max_incoming(128)
        .incoming_buffer_size(16384)
        .incoming_buffer_size_total(512 * 1024);
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

/// Spawns the DoH3 (RFC 9114 / RFC 8484) listener on UDP port 443.
pub async fn start_doh3_server(
    state: Arc<AppState>,
    bind_host: &str,
    port: u16,
    rustls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config = create_doh3_quinn_config(rustls_config)?;
    let endpoint = super::bind_quic_endpoint(bind_host, port, config)?;
    serve_doh3(state, endpoint, shutdown_rx).await
}

pub async fn serve_doh3(
    state: Arc<AppState>,
    endpoint: Endpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bind_addr = endpoint.local_addr()?;
    info!(
        "[doh3] AmarDNS DoH3 server listening on udp://{} (RFC 9114, ALPN: h3)",
        bind_addr
    );
    let app = super::doh::create_doh_router(state.clone());
    let conn_limiter = Arc::new(tokio::sync::Semaphore::new(state.config.connection_limit()));
    let streams = Arc::new(tokio::sync::Semaphore::new(
        state.config.connection_limit() * 2,
    ));

    loop {
        tokio::select! {
            incoming_conn = endpoint.accept() => {
                match incoming_conn {
                    Some(incoming) => {
                        let permit = match conn_limiter.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                incoming.refuse();
                                continue;
                            }
                        };
                        let state = state.clone();
                        let app = app.clone();
                        let streams = streams.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match incoming.await {
                                Ok(conn) => {
                                    handle_doh3_connection(state, app, conn, streams).await;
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
                if changed.is_err() || *shutdown_rx.borrow() {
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
async fn handle_doh3_connection(
    state: Arc<AppState>,
    app: axum::Router,
    conn: quinn::Connection,
    streams: Arc<tokio::sync::Semaphore>,
) {
    let client_ip = conn.remote_address().ip().to_canonical();

    if !state.check_rate_limit(client_ip, None) {
        conn.close(0x01u32.into(), b"rate limit exceeded");
        return;
    }

    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let mut server = match h3::server::builder()
        .max_field_section_size(16384)
        .build(h3_conn)
        .await
    {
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
                let Ok(permit) = streams.clone().try_acquire_owned() else {
                    conn.close(0x107u32.into(), b"HTTP/3 request capacity reached");
                    break;
                };
                let app = app.clone();
                let peer = conn.remote_address();
                tokio::spawn(async move {
                    let _permit = permit;
                    let request = async {
                        match resolver.resolve_request().await {
                            Ok((req, stream)) => {
                                handle_doh3_request(app, req, stream, peer).await;
                            }
                            Err(error) => {
                                debug!("[doh3] Request read failed for {client_ip}: {error}")
                            }
                        }
                    };
                    if tokio::time::timeout(DOH3_REQUEST_TIMEOUT, request)
                        .await
                        .is_err()
                    {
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
    mut app: axum::Router,
    mut req: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    peer: std::net::SocketAddr,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    let path = req.uri().path();
    if !matches!(path, "/" | "/dns-query" | "/resolve") {
        let mut response = http::Response::new(());
        *response.status_mut() = http::StatusCode::NOT_FOUND;
        let _ = stream.send_response(response).await;
        let _ = stream.finish().await;
        return;
    }
    if path == "/" {
        let mut parts = req.uri().clone().into_parts();
        let query = req
            .uri()
            .query()
            .map(|q| format!("/dns-query?{q}"))
            .unwrap_or_else(|| "/dns-query".into());
        let Ok(path) = query.parse() else {
            return;
        };
        parts.path_and_query = Some(path);
        let Ok(uri) = http::Uri::from_parts(parts) else {
            return;
        };
        *req.uri_mut() = uri;
    }
    *req.version_mut() = http::Version::HTTP_3;
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    let mut body = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                let length = chunk.remaining();
                if length > DOH3_MAX_QUERY_SIZE - body.len() {
                    let mut response = http::Response::new(());
                    *response.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
                    let _ = stream.send_response(response).await;
                    let _ = stream.finish().await;
                    return;
                }
                body.extend_from_slice(&chunk.copy_to_bytes(length));
            }
            Ok(None) => break,
            Err(_) => return,
        }
    }
    let Ok(response) = app.call(req.map(|_| axum::body::Body::from(body))).await;
    let (mut parts, body) = response.into_parts();
    parts.version = http::Version::HTTP_3;
    for header in [
        http::header::CONNECTION,
        http::header::TRANSFER_ENCODING,
        http::header::UPGRADE,
    ] {
        parts.headers.remove(header);
    }
    let Ok(body) = axum::body::to_bytes(body, 1024 * 1024).await else {
        return;
    };
    if stream
        .send_response(http::Response::from_parts(parts, ()))
        .await
        .is_ok()
    {
        if !body.is_empty() {
            let _ = stream.send_data(body).await;
        }
        let _ = stream.finish().await;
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
