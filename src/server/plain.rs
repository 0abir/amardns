use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, info};

use crate::dns::parser;
use crate::state::AppState;

pub async fn start_plain_udp(
    state: Arc<AppState>,
    host: &str,
    port: u16,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let socket = UdpSocket::from_std(super::bind_udp(host, port)?)?;
    serve_plain_udp(state, socket, shutdown_rx).await
}

pub async fn serve_plain_udp(
    state: Arc<AppState>,
    socket: UdpSocket,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    info!(
        "[plain53] UDP DNS listener active on {}",
        socket.local_addr()?
    );
    let socket = Arc::new(socket);
    let permits = Arc::new(tokio::sync::Semaphore::new(256));
    let mut cookie_secret = [0; 32];
    if state.config.dns_token_secret.is_empty() {
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new()
            .fill(&mut cookie_secret)
            .map_err(|_| std::io::Error::other("DNS cookie entropy unavailable"))?;
    } else {
        cookie_secret.copy_from_slice(
            ring::digest::digest(
                &ring::digest::SHA256,
                state.config.dns_token_secret.as_bytes(),
            )
            .as_ref(),
        );
    }
    let mut queries = tokio::task::JoinSet::new();
    let mut buf = [0; 4097];
    loop {
        let (length, peer) = tokio::select! {
            Some(_) = queries.join_next(), if !queries.is_empty() => continue,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() { break; }
                continue;
            }
            result = socket.recv_from(&mut buf) => result?,
        };
        if length < 12 || length == buf.len() || buf[2] & 0x80 != 0 {
            continue;
        }
        let client_ip = peer.ip().to_canonical();
        let permit = permits.clone().try_acquire_owned();
        if !state.check_rate_limit(client_ip, None) || permit.is_err() {
            state
                .metrics
                .burst_events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            continue;
        }
        let mut query = buf[..length].to_vec();
        let state = state.clone();
        let sock = socket.clone();
        queries.spawn(async move {
            let _permit = permit;
            let limit = parser::edns_udp_payload_size(&query);
            let cookie = match parser::checked_dns_cookie(&query) {
                Ok(cookie) => cookie.map(<[u8]>::to_vec),
                Err(_) => {
                    let response = parser::cookie_error_response(&query, 1);
                    let _ = sock.send_to(&response, peer).await;
                    return;
                }
            };
            // Cookies authenticate a single hop and must never be sent to the upstream resolver.
            if cookie.is_some() {
                parser::clear_cookie_options(&mut query);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            let secret = &cookie_secret;
            let invalid_cookie = cookie.as_ref().is_some_and(|cookie| {
                cookie.len() > 8
                    && !parser::verify_server_cookie(
                        secret,
                        client_ip,
                        &cookie[..8],
                        &cookie[8..],
                        now,
                    )
            });
            let mut resp = if invalid_cookie
                && !state
                    .is_private_mode
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                parser::cookie_error_response(&query, 23)
            } else {
                super::doh::process_dns_wire_packet(
                    state.clone(),
                    &query,
                    client_ip,
                    None,
                    "Plain53-UDP",
                )
                .await
            };
            if let Some(cookie) = cookie {
                let client = &cookie[..8];
                let server = parser::generate_server_cookie(secret, client_ip, client, now);
                parser::clear_cookie_options(&mut resp);
                parser::append_cookie_to_response(&mut resp, client, &server);
            }
            if resp.len() > limit {
                resp = parser::truncate_response_properly(&resp, limit);
            }
            let _ = sock.send_to(&resp, peer).await;
        });
    }
    while queries.join_next().await.is_some() {}
    Ok(())
}

/// Start a plain TCP DNS listener on the requested interface.
pub async fn start_plain_tcp(
    state: Arc<AppState>,
    host: &str,
    port: u16,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = super::dot::create_dual_stack_tcp_listener(super::bind_address(host, port)?)?;
    serve_plain_tcp(state, listener, shutdown_rx).await
}

pub async fn serve_plain_tcp(
    state: Arc<AppState>,
    listener: TcpListener,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    info!("[plain53] TCP DNS listener active on {}", addr);
    let mut connections = tokio::task::JoinSet::new();
    let conn_limiter = Arc::new(tokio::sync::Semaphore::new(state.config.connection_limit()));

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("[plain53] TCP listener shutting down");
                    break;
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            result = listener.accept() => {
                match result {
                    Ok((stream, peer)) => {
                        let permit = match conn_limiter.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                debug!("[plain53] TCP connection limit reached for {}", peer);
                                drop(stream);
                                continue;
                            }
                        };
                        let state2 = state.clone();
                        let stop = shutdown_rx.clone();
                        connections.spawn(async move {
                            let _permit = permit;
                            super::dot::serve_framed_dns(stream, peer, state2, None, "Plain53-TCP", Duration::from_secs(10), stop).await;
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn edns_cookie_exchange_and_payload_limit() {
        let mut query = parser::build_query_wire("allowed.test", 1);
        assert_eq!(parser::edns_udp_payload_size(&query), 512);
        let client = [3; 8];
        let signed = parser::generate_server_cookie(
            b"cookie key",
            "192.0.2.10".parse().unwrap(),
            &client,
            1000,
        );
        parser::append_cookie_to_response(&mut query, &client, &signed);
        assert_eq!(parser::edns_udp_payload_size(&query), 1232);
        assert_eq!(
            parser::parse_dns_cookie(&query),
            Some((client.to_vec(), Some(signed.clone())))
        );
        parser::clear_cookie_options(&mut query);
        assert!(parser::parse_dns_cookie(&query).is_none());
        let mut response = parser::cookie_error_response(&query, 23);
        parser::append_cookie_to_response(&mut response, &client, &signed);
        assert_eq!(response[3] & 15, 7);
        let opt = response.len() - 39;
        assert_eq!(response[opt + 5], 1);
        assert_eq!(
            parser::parse_dns_cookie(&response),
            Some((client.to_vec(), Some(signed)))
        );
    }

    #[test]
    fn test_resolve_socket_addr_and_plain_dns_cookie_contract() {
        // 1. Dual-stack unspecified IPv6 wildcard
        let addr_v6_wildcard = super::super::bind_address("::", 53).unwrap();
        assert_eq!(
            addr_v6_wildcard,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 53)
        );

        // 2. Standard IPv4 wildcard
        let addr_v4_wildcard = super::super::bind_address("0.0.0.0", 53).unwrap();
        assert_eq!(
            addr_v4_wildcard,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53)
        );

        // 3. Localhost IPv4
        let addr_v4_local = super::super::bind_address("127.0.0.1", 5053).unwrap();
        assert_eq!(
            addr_v4_local,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 5053)
        );

        // 4. Localhost IPv6 bracketed
        let addr_v6_bracketed = super::super::bind_address("[::1]", 5053).unwrap();
        assert_eq!(
            addr_v6_bracketed,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5053)
        );

        // 5. Bare IPv6 address (without brackets)
        let addr_v6_bare = super::super::bind_address("::1", 5053).unwrap();
        assert_eq!(
            addr_v6_bare,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5053)
        );

        assert!(super::super::bind_address("invalid host", 53).is_err());

        // 7. Verify RFC 7873 cookie generation and verification contract used by UDP worker
        let secret = b"super-secure-production-cookie-token-secret-64-characters-long!";
        let client_cookie = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let timestamp = 1700000000u32;

        let server_cookie = crate::dns::parser::generate_server_cookie(
            secret,
            client_ip,
            &client_cookie,
            timestamp,
        );

        assert!(crate::dns::parser::verify_server_cookie(
            secret,
            client_ip,
            &client_cookie,
            &server_cookie,
            timestamp + 60,
        ));

        // Mismatched client IP must fail verification
        assert!(!crate::dns::parser::verify_server_cookie(
            secret,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            &client_cookie,
            &server_cookie,
            timestamp + 60,
        ));
    }
}
