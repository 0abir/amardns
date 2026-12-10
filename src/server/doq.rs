// src/server/doq.rs
// Ultra-fast, zero-GC DNS-over-QUIC (DoQ, RFC 9250) server engine for AmarDNS.
// Runs on UDP port 853 with ALPN "doq", eliminating head-of-line blocking and
// providing instant connection migration across cellular/WiFi networks.

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, VarInt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{debug, info};

use crate::dns::parser::build_servfail_response;
use crate::state::AppState;

const DOQ_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DOQ_READ_TIMEOUT: Duration = Duration::from_secs(8);
const DOQ_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Builds a Quinn ServerConfig from a Rustls ServerConfig with DoQ transport tuning.
pub fn create_doq_quinn_config(
    rustls_config: Arc<tokio_rustls::rustls::ServerConfig>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let quic_crypto = QuicServerConfig::try_from(rustls_config)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        VarInt::from_u32(DOQ_IDLE_TIMEOUT.as_millis() as u32).into(),
    ));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(32));
    transport.stream_receive_window(VarInt::from_u32(65537));
    transport.receive_window(VarInt::from_u32(128 * 1024));
    transport.send_window(128 * 1024);
    transport.datagram_receive_buffer_size(None);
    transport.max_concurrent_uni_streams(0u32.into());
    server_config
        .max_incoming(128)
        .incoming_buffer_size(16384)
        .incoming_buffer_size_total(512 * 1024);
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

/// Spawns the DoQ (RFC 9250) listener on UDP port 853.
pub async fn start_doq_server(
    state: Arc<AppState>,
    bind_host: &str,
    port: u16,
    rustls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config = create_doq_quinn_config(rustls_config)?;
    let endpoint = super::bind_quic_endpoint(bind_host, port, config)?;
    serve_doq(state, endpoint, shutdown_rx).await
}

pub async fn serve_doq(
    state: Arc<AppState>,
    endpoint: Endpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bind_addr = endpoint.local_addr()?;
    info!(
        "[doq] AmarDNS DoQ server listening on udp://{} (RFC 9250, ALPN: doq)",
        bind_addr
    );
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
                        let streams = streams.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match incoming.await {
                                Ok(conn) => {
                                    handle_doq_connection(state, conn, streams).await;
                                }
                                Err(e) => {
                                    debug!("[doq] Handshake failed: {}", e);
                                }
                            }
                        });
                    }
                    None => break,
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("[doq] Shutting down DoQ listener gracefully...");
                    endpoint.close(0u32.into(), b"server shutdown");
                    break;
                }
            }
        }
    }

    endpoint.wait_idle().await;
    info!("[doq] DoQ listener shutdown complete.");
    Ok(())
}

/// Handles a single established QUIC connection for DoQ.
async fn handle_doq_connection(
    state: Arc<AppState>,
    conn: quinn::Connection,
    streams: Arc<tokio::sync::Semaphore>,
) {
    let client_ip = conn.remote_address().ip().to_canonical();
    // Extract SNI from Quinn QUIC handshake
    let sni = conn
        .handshake_data()
        .and_then(|any| any.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hd| hd.server_name);

    let dev_tag = sni
        .as_deref()
        .and_then(crate::security::auth::parse_friendly_device_slug);

    // Connection-level rate limit check with device identity
    if !state.check_rate_limit(client_ip, dev_tag.as_deref()) {
        conn.close(0x04u32.into(), b"rate limit exceeded");
        return;
    }

    loop {
        match conn.accept_bi().await {
            Ok((mut send, mut recv)) => {
                let Ok(permit) = streams.clone().try_acquire_owned() else {
                    let _ = recv.stop(0x04u32.into());
                    let _ = send.reset(0x04u32.into());
                    continue;
                };
                let conn = conn.clone();
                let state_c = state.clone();
                let dev_tag_c = dev_tag.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_doq_stream(state_c, send, recv, conn, dev_tag_c).await;
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed { .. })
            | Err(quinn::ConnectionError::ConnectionClosed { .. })
            | Err(quinn::ConnectionError::TimedOut)
            | Err(quinn::ConnectionError::LocallyClosed) => {
                break;
            }
            Err(e) => {
                debug!("[doq] Stream accept error from {}: {}", client_ip, e);
                break;
            }
        }
    }
}

/// Handles a client-initiated bidirectional stream on a DoQ connection (RFC 9250 Section 4.2).
async fn handle_doq_stream(
    state: Arc<AppState>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    dev_tag: Option<String>,
) {
    let client_ip = conn.remote_address().ip().to_canonical();
    // Read 2-octet length prefix in network byte order
    let mut len_buf = [0u8; 2];
    let read_res = tokio::time::timeout(DOQ_READ_TIMEOUT, recv.read_exact(&mut len_buf)).await;
    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(quinn::ReadExactError::FinishedEarly(_))) => {
            conn.close(0x02u32.into(), b"incomplete DoQ message");
            return;
        }
        Ok(Err(e)) => {
            debug!("[doq] Stream read prefix error: {:?}", e);
            return;
        }
        Err(_) => {
            debug!("[doq] Stream read timeout");
            return;
        }
    }

    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < 12 {
        conn.close(0x02u32.into(), b"invalid DNS message length");
        return;
    }

    let mut query = vec![0u8; msg_len];
    let body_res = tokio::time::timeout(DOQ_READ_TIMEOUT, recv.read_exact(&mut query)).await;
    if matches!(body_res, Ok(Err(quinn::ReadExactError::FinishedEarly(_)))) {
        conn.close(0x02u32.into(), b"incomplete DoQ message");
        return;
    }
    if !matches!(body_res, Ok(Ok(_))) {
        debug!("[doq] Stream read query body error");
        return;
    }

    if query[..2] != [0, 0]
        || query[2] & 0x80 != 0
        || crate::dns::parser::edns_option(&query, 11).is_ok_and(|opt| opt.is_some())
    {
        conn.close(0x02u32.into(), b"invalid DoQ question");
        return;
    }
    // Each stream carries exactly one query followed by FIN.
    let mut tail = [0; 1];
    match tokio::time::timeout(DOQ_READ_TIMEOUT, recv.read(&mut tail)).await {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(_))) => {
            conn.close(0x02u32.into(), b"more than one DoQ message on stream");
            return;
        }
        _ => return,
    }

    // Per-query rate limit check
    let resp_bytes = if !state.check_rate_limit(client_ip, dev_tag.as_deref()) {
        build_servfail_response(&query)
    } else {
        tokio::select! {
            response = crate::server::doh::process_dns_wire_packet(state.clone(), &query, client_ip, dev_tag.as_deref(), "DoQ") => response,
            _ = send.stopped() => return,
        }
    };

    // Write 2-octet length prefix followed by response packet
    let resp_len = resp_bytes.len() as u16;
    let write_fut = async {
        send.write_all(&resp_len.to_be_bytes()).await?;
        send.write_all(&resp_bytes).await?;
        Ok::<(), quinn::WriteError>(())
    };

    if let Ok(Ok(())) = tokio::time::timeout(DOQ_WRITE_TIMEOUT, write_fut).await {
        // In RFC 9250, a stream finishes after one transaction
        let _ = send.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::tls::DynamicCertResolver;

    #[test]
    fn test_create_doq_quinn_config() {
        let resolver = Arc::new(
            DynamicCertResolver::from_self_signed(&["amardns.local".to_string()]).unwrap(),
        );
        let rustls_cfg = crate::server::tls::create_dynamic_doq_server_config(resolver).unwrap();
        let quinn_cfg = create_doq_quinn_config(rustls_cfg);
        assert!(quinn_cfg.is_ok());
    }
}
