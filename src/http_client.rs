/// Builds an outbound HTTP client with the project's Rustls crypto provider installed.
pub(crate) fn builder() -> reqwest::ClientBuilder {
    install_tls_provider();
    reqwest::Client::builder()
}

#[doc(hidden)]
pub fn install_tls_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        // Keep the existing ring backend for the shared HTTP, TLS, and QUIC configuration.
        #[allow(deprecated, reason = "ring remains the configured crypto backend")]
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

pub(crate) async fn bounded_text(mut response: reqwest::Response, limit: usize) -> Option<String> {
    if !response.status().is_success() || response.content_length().is_some_and(|n| n > limit as u64) {
        return None;
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > limit - data.len() {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    String::from_utf8(data).ok()
}
