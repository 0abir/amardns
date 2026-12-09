/// Builds an outbound HTTP client with the project's Rustls crypto provider installed.
pub(crate) fn builder() -> reqwest::ClientBuilder {
    install_tls_provider();
    reqwest::Client::builder()
}

pub(crate) fn install_tls_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        // Keep the existing ring backend for the shared HTTP, TLS, and QUIC configuration.
        #[allow(deprecated, reason = "ring remains the configured crypto backend")]
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}
