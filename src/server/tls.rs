use axum::extract::ConnectInfo;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tower_service::Service;

/// Loads certificates and private key from PEM files and creates a rustls::ServerConfig.
pub fn load_tls_config(
    cert_path: &str,
    key_path: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    // 1. Read PEM certificate chain
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| format!("Failed to open TLS certificate file '{}': {}", cert_path, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            format!(
                "Failed to parse TLS certificates from '{}': {}",
                cert_path, e
            )
        })?;

    if certs.is_empty() {
        return Err(format!("No valid PEM certificates found in '{}'", cert_path).into());
    }

    // 2. Read PEM private key (supports PKCS8, RSA PKCS1, and SEC1 EC keys)
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| format!("Failed to parse TLS private key from '{}': {}", key_path, e))?;

    // 3. Build rustls ServerConfig
    crate::http_client::install_tls_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS server configuration error: {}", e))?;

    if !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols;
    }

    Ok(Arc::new(config))
}

/// Creates TLS configuration optimized for DoH (HTTP/2 + HTTP/1.1 ALPN).
#[allow(dead_code)]
pub fn create_doh_tls_config(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    load_tls_config(
        cert_path,
        key_path,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
}

/// Creates TLS configuration optimized for DoT (RFC 7858 "dot" ALPN).
#[allow(dead_code)]
pub fn create_dot_tls_config(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
    load_tls_config(cert_path, key_path, vec![b"dot".to_vec()])
}

use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;

/// Shares the configured certificate across the TLS and QUIC listeners.
#[derive(Debug)]
pub struct DynamicCertResolver {
    current: Arc<CertifiedKey>,
}

impl DynamicCertResolver {
    pub fn new(certified_key: Arc<CertifiedKey>) -> Self {
        Self {
            current: certified_key,
        }
    }

    pub fn from_pem(
        cert_path: &str,
        key_path: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;

        if certs.is_empty() {
            return Err(format!("No certificates found in '{}'", cert_path).into());
        }

        let key = PrivateKeyDer::from_pem_file(key_path)?;

        let signing_key = tokio_rustls::rustls::crypto::ring::sign::any_supported_type(&key)
            .map_err(|e| format!("Signing key error: {}", e))?;

        let certified_key = CertifiedKey::new(certs, signing_key);
        certified_key.keys_match()?;
        Ok(Self::new(Arc::new(certified_key)))
    }

    pub fn from_self_signed(
        domains: &[String],
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut subject_alt_names = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        if let Ok(app_name) = std::env::var("FLY_APP_NAME") {
            subject_alt_names.push(format!("{}.fly.dev", app_name));
        }
        for d in domains {
            if !subject_alt_names.contains(d) {
                subject_alt_names.push(d.clone());
            }
        }
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = rcgen::CertificateParams::new(subject_alt_names)?.self_signed(&key_pair)?;
        let cert_der = cert.der().to_vec();
        let key_der = key_pair.serialize_der();

        let cert_chain = vec![CertificateDer::from(cert_der)];
        let private_key = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
            tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
        );

        let signing_key =
            tokio_rustls::rustls::crypto::ring::sign::any_supported_type(&private_key)
                .map_err(|e| format!("Signing key error: {}", e))?;

        let certified_key = Arc::new(CertifiedKey::new(cert_chain, signing_key));
        Ok(Self::new(certified_key))
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.current.clone())
    }
}

/// Creates a dynamic rustls ServerConfig for DoT backed by a shared certificate resolver.
/// Uses flexible ALPN (accepts both ALPN "dot" and clients with no ALPN like Android/doggo).
pub fn create_dynamic_dot_server_config(
    resolver: Arc<DynamicCertResolver>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    crate::http_client::install_tls_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    config.alpn_protocols = vec![b"dot".to_vec()];
    Ok(Arc::new(config))
}

/// Creates a dynamic rustls ServerConfig for DoH/HTTPS backed by a shared certificate resolver.
/// Configures ALPN for HTTP/2 and HTTP/1.1.
pub fn create_dynamic_doh_server_config(
    resolver: Arc<DynamicCertResolver>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    crate::http_client::install_tls_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Creates a dynamic rustls ServerConfig for DoQ (RFC 9250 "doq" ALPN) backed by a shared certificate resolver.
pub fn create_dynamic_doq_server_config(
    resolver: Arc<DynamicCertResolver>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    crate::http_client::install_tls_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"doq".to_vec()];
    Ok(Arc::new(config))
}

/// Creates a dynamic rustls ServerConfig for DoH3 (RFC 9114 "h3" ALPN) backed by a shared certificate resolver.
pub fn create_dynamic_doh3_server_config(
    resolver: Arc<DynamicCertResolver>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    crate::http_client::install_tls_provider();
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(config))
}

/// Serve a supplied Axum router over native TLS until the shutdown future completes.
pub async fn serve_axum_tls<F>(
    listener: TcpListener,
    app: axum::Router,
    tls_config: Arc<rustls::ServerConfig>,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, rx) = tokio::sync::watch::channel(false);
    let serve = serve_http(
        listener,
        app,
        Some(tls_config),
        crate::config::Config::from_env(),
        rx,
    );
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => result?,
        _ = shutdown => { tx.send_replace(true); serve.await?; }
    }
    Ok(())
}

/// Serve both edge-terminated HTTP and native HTTPS with the same admission and timeout bounds.
pub async fn serve_http(
    listener: TcpListener,
    app: axum::Router,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    config: crate::config::Config,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let acceptor = tls_config.map(TlsAcceptor::from);
    let permits = Arc::new(tokio::sync::Semaphore::new(config.connection_limit()));
    let requests = Arc::new(tokio::sync::Semaphore::new(config.connection_limit() * 2));
    let uploads = Arc::new(tokio::sync::Semaphore::new(
        (config.total_mem_cap as usize / 32).clamp(1, 16),
    ));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = async { let _ = shutdown.wait_for(|stop| *stop).await; } => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            result = listener.accept() => {
                let (mut tcp, peer) = match result {
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    result => result?,
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                let acceptor = acceptor.clone();
                let requests = requests.clone();
                let uploads = uploads.clone();
                let app = app.clone();
                let trusted = config.is_trusted_proxy(peer.ip());
                let stop = shutdown.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = tcp.set_nodelay(true);
                    let (peer, prefix) = crate::server::dot::parse_proxy_from_peer(&mut tcp, peer, trusted).await;
                    let stream = crate::server::dot::PrefixedStream::new(prefix, tcp);
                    match acceptor {
                        Some(acceptor) => {
                            if let Ok(Ok(tls)) = tokio::time::timeout(std::time::Duration::from_secs(8), acceptor.accept(stream)).await {
                                serve_http_connection(tls, peer, app, requests, uploads, stop).await;
                            }
                        }
                        None => serve_http_connection(stream, peer, app, requests, uploads, stop).await,
                    }
                });
            }
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

async fn serve_http_connection<S>(
    stream: S,
    peer: std::net::SocketAddr,
    app: axum::Router,
    requests: Arc<tokio::sync::Semaphore>,
    uploads: Arc<tokio::sync::Semaphore>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(10))
        .max_buf_size(32768);
    builder
        .http2()
        .max_concurrent_streams(32)
        .max_send_buf_size(65536)
        .max_header_list_size(32768);
    let service =
        hyper::service::service_fn(move |mut req: http::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(ConnectInfo(peer));
            let mut app = app.clone();
            let permit = requests.clone().try_acquire_owned();
            let uploads = uploads.clone();
            async move {
                use axum::response::IntoResponse;
                use hyper::body::Body as _;
                let Ok(_permit) = permit else {
                    return Ok(http::StatusCode::SERVICE_UNAVAILABLE.into_response());
                };
                let (parts, body) = req.into_parts();
                let dns = matches!(parts.uri.path(), "/dns-query" | "/" | "/resolve");
                // Reserve a bounded slot before buffering larger administrative bodies.
                let _upload = if !body.is_end_stream() && !dns {
                    match uploads.try_acquire_owned() {
                        Ok(slot) => Some(slot),
                        Err(_) => return Ok(http::StatusCode::SERVICE_UNAVAILABLE.into_response()),
                    }
                } else {
                    None
                };
                // The AI import handler authenticates before reading, reserves a single
                // import slot, and applies its own larger byte limit and read deadline.
                if parts.uri.path() == "/api/ai/import"
                    || parts.uri.path().starts_with("/api/ai/import/")
                {
                    return app
                        .call(http::Request::from_parts(
                            parts,
                            axum::body::Body::new(body),
                        ))
                        .await;
                }
                let limit = if dns {
                    u16::MAX as usize
                } else {
                    2 * 1024 * 1024
                };
                let read = axum::body::to_bytes(axum::body::Body::new(body), limit);
                let bytes = match tokio::time::timeout(std::time::Duration::from_secs(15), read)
                    .await
                {
                    Ok(Ok(bytes)) => bytes,
                    Ok(Err(_)) => return Ok(http::StatusCode::PAYLOAD_TOO_LARGE.into_response()),
                    Err(_) => return Ok(http::StatusCode::REQUEST_TIMEOUT.into_response()),
                };
                app.call(http::Request::from_parts(
                    parts,
                    axum::body::Body::from(bytes),
                ))
                .await
            }
        });
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = async { let _ = stop.wait_for(|shutdown| *shutdown).await; } => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
        result = &mut connection => {
            if let Err(error) = result { tracing::debug!(%error, %peer, "HTTP connection closed"); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_tls_config_missing_files() {
        let res = load_tls_config("/nonexistent/cert.pem", "/nonexistent/key.pem", vec![]);
        assert!(res.is_err());
        assert!(create_doh_tls_config("/nonexistent/cert.pem", "/nonexistent/key.pem").is_err());
    }

    #[test]
    fn test_create_dot_tls_config_missing_files() {
        let res = create_dot_tls_config("/nonexistent/cert.pem", "/nonexistent/key.pem");
        assert!(res.is_err());
    }

    #[test]
    fn test_create_dynamic_dot_server_config() {
        let resolver = Arc::new(
            DynamicCertResolver::from_self_signed(&["dns.example.com".to_string()]).unwrap(),
        );
        let cfg = create_dynamic_dot_server_config(resolver);
        assert!(cfg.is_ok());
        let cfg = cfg.unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"dot".to_vec()]);
    }

    #[test]
    fn test_create_dynamic_doq_server_config() {
        let resolver = Arc::new(
            DynamicCertResolver::from_self_signed(&["dns.example.com".to_string()]).unwrap(),
        );
        let cfg = create_dynamic_doq_server_config(resolver).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"doq".to_vec()]);
    }

    #[test]
    fn test_create_dynamic_doh3_server_config() {
        let resolver = Arc::new(
            DynamicCertResolver::from_self_signed(&["dns.example.com".to_string()]).unwrap(),
        );
        let cfg = create_dynamic_doh3_server_config(resolver).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h3".to_vec()]);
    }
}
