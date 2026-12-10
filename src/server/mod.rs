pub mod api;
pub(crate) mod base64;
pub mod doh;
pub mod doh3;
pub mod doq;
pub mod dot;
pub mod plain;
pub mod tls;

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// Resolve the requested listen interface, preserving IPv4/IPv6 scope.
pub fn bind_address(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    (host, port).to_socket_addrs()?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no addresses for configured listen host",
        )
    })
}

/// Create an exclusively bound, nonblocking UDP socket on the configured interface.
pub fn bind_udp(host: &str, port: u16) -> std::io::Result<std::net::UdpSocket> {
    let addr = bind_address(host, port)?;
    let domain = socket2::Domain::for_address(addr);
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Bind a dedicated QUIC UDP endpoint. Exclusive binding detects port collisions at startup.
pub fn bind_quic_endpoint(
    host: &str,
    port: u16,
    config: quinn::ServerConfig,
) -> std::io::Result<quinn::Endpoint> {
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        bind_udp(host, port)?,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
}
