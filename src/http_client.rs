/// Builds an outbound HTTP client with the project's Rustls crypto provider installed.
pub(crate) fn builder() -> reqwest::ClientBuilder {
    install_tls_provider();
    reqwest::Client::builder()
}

#[doc(hidden)]
pub fn install_tls_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        #[cfg(feature = "hybrid-tls")]
        if hybrid_tls_requested() {
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .install_default()
                .expect("HYBRID_TLS requires installing the selected provider before TLS initialization");
            return;
        }
        #[allow(deprecated, reason = "ring is the classical TLS provider")]
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn hybrid_tls_requested() -> bool {
    std::env::var("HYBRID_TLS").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

pub(crate) async fn bounded_text(response: reqwest::Response, limit: usize) -> Option<String> {
    String::from_utf8(bounded_bytes(response, limit).await?).ok()
}

pub(crate) async fn bounded_bytes(
    mut response: reqwest::Response,
    limit: usize,
) -> Option<Vec<u8>> {
    if !response.status().is_success()
        || response.content_length().is_some_and(|n| n > limit as u64)
    {
        return None;
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > limit - data.len() {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    Some(data)
}

/// Stream LF-delimited feed records without retaining the full response.
pub(crate) async fn for_each_feed_line(
    mut response: reqwest::Response,
    limit: usize,
    mut consume: impl FnMut(&str),
) -> Result<(), String> {
    const MAX_LINE_BYTES: usize = 4096;
    if !response.status().is_success() {
        return Err(format!("Feed endpoint returned {}", response.status()));
    }
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err("Feed exceeds the download size limit".into());
    }

    let mut line = Vec::new();
    let mut skip_line = false;
    let mut received = 0;
    while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
        if chunk.len() > limit - received {
            return Err("Feed exceeds the download size limit".into());
        }
        received += chunk.len();
        for fragment in chunk.split_inclusive(|byte| *byte == b'\n') {
            let complete = fragment.ends_with(b"\n");
            if !skip_line && fragment.len() <= MAX_LINE_BYTES - line.len() {
                line.extend_from_slice(fragment);
            } else {
                skip_line = true;
            }
            if complete {
                if !skip_line && let Ok(text) = std::str::from_utf8(&line) {
                    consume(text.trim_end_matches(['\r', '\n']));
                }
                line.clear();
                skip_line = false;
            }
        }
    }
    if !skip_line
        && !line.is_empty()
        && let Ok(text) = std::str::from_utf8(&line)
    {
        consume(text.trim_end_matches('\r'));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn feed_response(body: Vec<u8>) -> reqwest::Response {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            for chunk in body.chunks(137) {
                if socket.write_all(chunk).await.is_err() {
                    break;
                }
            }
        });
        builder()
            .build()
            .unwrap()
            .get(format!("http://{address}"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn streamed_feed_bounds_input_and_skips_overlong_lines() {
        let mut bytes = b"first.example\r\n".to_vec();
        bytes.extend(std::iter::repeat_n(b'x', 5000));
        bytes.extend_from_slice(b"\nlast.example");
        let limit = bytes.len();
        let mut names = Vec::new();
        for_each_feed_line(feed_response(bytes.clone()).await, limit, |line| {
            names.push(line.to_owned())
        })
        .await
        .unwrap();
        assert_eq!(names, ["first.example", "last.example"]);
        assert!(
            for_each_feed_line(feed_response(bytes).await, limit - 1, |_| {})
                .await
                .is_err()
        );
    }
}
