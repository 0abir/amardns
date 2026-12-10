use amardns::config::Config;
use amardns::dns::parser::build_query_wire;
use amardns::server::doh::create_doh_router;
use amardns::server::doh3::{create_doh3_quinn_config, serve_doh3};
use amardns::server::doq::{create_doq_quinn_config, serve_doq};
use amardns::server::dot::serve_dot;
use amardns::server::plain::{serve_plain_tcp, serve_plain_udp};
use amardns::server::tls::{
    DynamicCertResolver, create_dynamic_doh_server_config, create_dynamic_doh3_server_config,
    create_dynamic_doq_server_config, create_dynamic_dot_server_config, serve_http,
};
use amardns::state::{AppState, BlockEntry};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

fn assert_blocked_answer(wire: &[u8]) {
    let (rcode, answers) =
        amardns::dns::parser::parse_answers_for_doh_json(wire, "e2e-blocked.test");
    assert_eq!(rcode, 0);
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].name.trim_end_matches('.'), "e2e-blocked.test");
    assert_eq!(answers[0].r#type, 1);
    assert_eq!(answers[0].data, "0.0.0.0");
}

#[test]
fn ota_preflight_checks_requested_tls_mode_without_runtime_secrets() {
    let run = |mode: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_amardns"))
            .env_clear()
            .env("HYBRID_TLS", mode)
            .arg("--verify")
            .output()
            .unwrap()
    };
    assert!(run("false").status.success());
    let enabled = run("true");
    assert_eq!(enabled.status.success(), cfg!(feature = "hybrid-tls"));
    if cfg!(feature = "hybrid-tls") {
        assert!(enabled.stdout.starts_with(b"AMARDNS_OK:"));
    } else {
        assert!(String::from_utf8_lossy(&enabled.stderr).contains("hybrid-tls feature"));
    }
    assert!(!run("typo").status.success());
}

#[test]
fn a_required_socket_or_certificate_failure_prevents_startup() {
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port().to_string();
    for (env, expected) in [
        (
            vec![
                ("TLS_ENABLED", "true"),
                ("TLS_CERT_PATH", "/missing/amardns-cert.pem"),
                ("TLS_KEY_PATH", "/missing/amardns-key.pem"),
            ],
            "No such file",
        ),
        (
            vec![("DOQ_ENABLED", "true"), ("DOQ_PORT", port.as_str())],
            "Address already in use",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_amardns"))
            .env_clear()
            .env("DISABLE_IN_PLACE_UPDATES", "1")
            .env("HOST", "127.0.0.1")
            .env("UDP_HOST", "127.0.0.1")
            .env("PORT", &port)
            .env("DOT_PORT", free_tcp_port_other_than(&port))
            .env("DOH3_ENABLED", "false")
            .env("DOQ_ENABLED", "false")
            .env("DB_PATH", ":memory:")
            .env("DNS_MASTER_KEY", "test-master-key-for-e2e")
            .envs(env)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "unexpected startup error: {stderr}"
        );
    }
}

fn free_tcp_port_other_than(occupied: &str) -> String {
    loop {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        if port != occupied {
            return port;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_e2e_all_protocols_suite() {
    amardns::http_client::install_tls_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let der = cert.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let certified_key = rustls::sign::CertifiedKey::from_der(
        vec![der.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        rustls::crypto::CryptoProvider::get_default().unwrap(),
    )
    .unwrap();
    let cert_resolver = Arc::new(DynamicCertResolver::new(Arc::new(certified_key)));
    let doh_tls = create_dynamic_doh_server_config(cert_resolver.clone()).unwrap();
    let dot_tls = create_dynamic_dot_server_config(cert_resolver.clone())
        .expect("Failed to create DoT TLS config");
    let doq_tls = create_dynamic_doq_server_config(cert_resolver.clone())
        .expect("Failed to create DoQ TLS config");
    let doh3_tls = create_dynamic_doh3_server_config(cert_resolver.clone())
        .expect("Failed to create DoH3 TLS config");

    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doq = amardns::server::bind_quic_endpoint(
        "127.0.0.1",
        0,
        create_doq_quinn_config(doq_tls).unwrap(),
    )
    .unwrap();
    let doh3 = amardns::server::bind_quic_endpoint(
        "127.0.0.1",
        0,
        create_doh3_quinn_config(doh3_tls).unwrap(),
    )
    .unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let tcp_port = tcp.local_addr().unwrap().port();
    let doh_port = doh.local_addr().unwrap().port();
    let dot_port = dot.local_addr().unwrap().port();
    let doq_port = doq.local_addr().unwrap().port();
    let doh3_port = doh3.local_addr().unwrap().port();

    let mut config = Config::from_env();
    config.host = "127.0.0.1".to_string();
    config.udp_host = "127.0.0.1".to_string();
    config.plain53_host = "127.0.0.1".to_string();
    config.plain53_udp_host = "127.0.0.1".to_string();
    config.port = doh_port;
    config.dot_port = dot_port;
    config.doq_port = doq_port;
    config.doh3_port = doh3_port;
    config.dns_master_key = "test-master-key".to_string();
    config.dns_access_mode = "public".to_string();
    config.custom_domains = vec!["dns.e2e.test".to_string()];
    config.db_path = ":memory:".to_string();

    let state = Arc::new(AppState::new(config));
    state.custom_blocklist.write().insert(
        "e2e-blocked.test".to_string(),
        BlockEntry {
            domain: "e2e-blocked.test".to_string(),
            reason: "custom_block".to_string(),
            source: "manual".to_string(),
            tag: "CUSTOM".to_string(),
            auto: false,
            created_at: 0,
        },
    );

    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(serve_plain_udp(
        state.clone(),
        udp,
        state.shutdown_rx.clone(),
    ));
    tasks.spawn(serve_plain_tcp(
        state.clone(),
        tcp,
        state.shutdown_rx.clone(),
    ));
    tasks.spawn(serve_dot(
        state.clone(),
        dot,
        Some(dot_tls),
        state.shutdown_rx.clone(),
    ));
    tasks.spawn(serve_http(
        doh,
        create_doh_router(state.clone()),
        Some(doh_tls),
        state.config.clone(),
        state.shutdown_rx.clone(),
    ));
    let doq_task = tokio::spawn(serve_doq(state.clone(), doq, state.shutdown_rx.clone()));
    let doh3_task = tokio::spawn(serve_doh3(state.clone(), doh3, state.shutdown_rx.clone()));
    let req_client = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_der(der.as_ref()).unwrap()])
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let query_wire = build_query_wire("e2e-blocked.test", 1);
    let prefix = (query_wire.len() as u16).to_be_bytes();

    // ─── Test 1: Plain UDP (RFC 1035) ──────────────────────────────────────────
    {
        let udp_client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("Client UDP bind failed");
        udp_client
            .send_to(&query_wire, format!("127.0.0.1:{}", udp_port))
            .await
            .expect("UDP send failed");
        let mut buf = [0u8; 1024];
        let (len, _) = tokio::time::timeout(Duration::from_secs(3), udp_client.recv_from(&mut buf))
            .await
            .expect("UDP timeout")
            .expect("UDP recv failed");
        assert!(len >= 12, "UDP response packet too short: {} bytes", len);
        assert_eq!(&buf[0..2], &query_wire[0..2], "UDP Transaction ID mismatch");
        assert_ne!(buf[2] & 0x80, 0, "UDP QR bit not set to response");
        assert_blocked_answer(&buf[..len]);
    }

    // ─── Test 2: Plain TCP (RFC 1035 / RFC 7766) ───────────────────────────────
    {
        let mut tcp_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", tcp_port))
            .await
            .expect("TCP connect failed");
        tcp_stream
            .write_all(&prefix)
            .await
            .expect("TCP write prefix failed");
        tcp_stream
            .write_all(&query_wire)
            .await
            .expect("TCP write query failed");

        let mut len_buf = [0u8; 2];
        tcp_stream
            .read_exact(&mut len_buf)
            .await
            .expect("TCP read len prefix failed");
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        tcp_stream
            .read_exact(&mut resp_buf)
            .await
            .expect("TCP read response payload failed");
        assert_eq!(
            &resp_buf[0..2],
            &query_wire[0..2],
            "TCP Transaction ID mismatch"
        );
        assert_ne!(resp_buf[2] & 0x80, 0, "TCP QR bit not set to response");
        assert_blocked_answer(&resp_buf);
    }

    // ─── Test 3: DoT (DNS-over-TLS, RFC 7858) ──────────────────────────────────
    {
        let mut client_tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"dot".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_cfg));
        let tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", dot_port))
            .await
            .expect("DoT TCP connect failed");
        let server_name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap()
            .to_owned();
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .expect("DoT TLS handshake failed");

        tls_stream
            .write_all(&prefix)
            .await
            .expect("DoT write prefix failed");
        tls_stream
            .write_all(&query_wire)
            .await
            .expect("DoT write query failed");

        let mut dot_len_buf = [0u8; 2];
        tls_stream
            .read_exact(&mut dot_len_buf)
            .await
            .expect("DoT read length prefix failed");
        let dot_resp_len = u16::from_be_bytes(dot_len_buf) as usize;
        let mut dot_resp_buf = vec![0u8; dot_resp_len];
        tls_stream
            .read_exact(&mut dot_resp_buf)
            .await
            .expect("DoT read response payload failed");
        assert_eq!(
            &dot_resp_buf[0..2],
            &query_wire[0..2],
            "DoT Transaction ID mismatch"
        );
        assert_ne!(dot_resp_buf[2] & 0x80, 0, "DoT QR bit not set to response");
        assert_blocked_answer(&dot_resp_buf);
    }

    // ─── Test 4: DoH (DNS-over-HTTPS / RFC 8484 wire & RFC 8427 JSON) ──────────
    {
        // 4a. Binary Wire POST /dns-query
        let doh_post_resp = req_client
            .post(format!("https://127.0.0.1:{}/dns-query", doh_port))
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query_wire.clone())
            .send()
            .await
            .expect("DoH POST request failed");
        assert_eq!(doh_post_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(doh_post_resp.version(), http::Version::HTTP_2);
        assert_eq!(
            doh_post_resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("application/dns-message")
        );
        let doh_bytes = doh_post_resp.bytes().await.unwrap();
        assert_blocked_answer(doh_bytes.as_ref());
        assert_eq!(
            &doh_bytes[0..2],
            &query_wire[0..2],
            "DoH Transaction ID mismatch"
        );

        for tag in ["e2e-phone", "e2e-tablet"] {
            req_client
                .post(format!("https://127.0.0.1:{doh_port}/dns-query"))
                .header("Content-Type", "application/dns-message")
                .header("X-Device-Id", tag)
                .body(query_wire.clone())
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        let status: serde_json::Value = req_client
            .get(format!("https://127.0.0.1:{doh_port}/api/status"))
            .bearer_auth("test-master-key")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status["ai"]["activeIps"], 1);
        let devices = status["devices"].as_array().unwrap();
        for tag in ["e2e-phone", "e2e-tablet"] {
            let device = devices.iter().find(|device| device["id"] == tag).unwrap();
            assert_eq!(device["ip"], "127.0.0.1");
        }

        // 4b. REST JSON GET /resolve?name=...
        let doh_json_resp = req_client
            .get(format!(
                "https://127.0.0.1:{}/resolve?name=e2e-blocked.test&type=A",
                doh_port
            ))
            .send()
            .await
            .expect("DoH JSON GET request failed");
        assert_eq!(doh_json_resp.status(), reqwest::StatusCode::OK);
        let json_val: serde_json::Value = doh_json_resp.json().await.unwrap();
        assert_eq!(json_val["Status"], 0);
        assert_eq!(json_val["Answer"][0]["data"], "0.0.0.0");

        // 4c. Telemetry endpoints (/health & /metrics)
        let health_resp = req_client
            .get(format!("https://127.0.0.1:{}/health", doh_port))
            .send()
            .await
            .expect("Health GET failed");
        assert_eq!(
            health_resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
        for (path, status) in [("/live", 200), ("/ready", 503)] {
            let response = req_client
                .get(format!("https://127.0.0.1:{doh_port}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status);
        }

        let metrics_resp = req_client
            .get(format!("https://127.0.0.1:{}/metrics", doh_port))
            .header("Authorization", "Bearer test-master-key")
            .send()
            .await
            .expect("Metrics GET failed");
        assert_eq!(metrics_resp.status(), reqwest::StatusCode::OK);
    }

    // ─── Test 5: DoQ (DNS-over-QUIC, RFC 9250) ─────────────────────────────────
    {
        let mut query_wire = query_wire.clone();
        query_wire[..2].copy_from_slice(&[0, 0]);
        let mut doq_client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        doq_client_tls.alpn_protocols = vec![b"doq".to_vec()];
        let doq_quic_client_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(doq_client_tls)
            .expect("Failed to build DoQ QuicClientConfig");
        let mut doq_client_cfg = quinn::ClientConfig::new(Arc::new(doq_quic_client_cfg));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(quinn::VarInt::from_u32(10_000).into()));
        doq_client_cfg.transport_config(Arc::new(transport));

        let mut doq_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("Failed to create DoQ client endpoint");
        doq_endpoint.set_default_client_config(doq_client_cfg);

        let doq_conn = doq_endpoint
            .connect(
                format!("127.0.0.1:{}", doq_port).parse().unwrap(),
                "localhost",
            )
            .expect("DoQ connect initiation failed")
            .await
            .expect("DoQ QUIC handshake failed");

        let (mut doq_send, mut doq_recv) = doq_conn
            .open_bi()
            .await
            .expect("Failed to open DoQ bidi stream");
        doq_send
            .write_all(&prefix)
            .await
            .expect("DoQ write prefix failed");
        doq_send
            .write_all(&query_wire)
            .await
            .expect("DoQ write query failed");
        doq_send.finish().expect("DoQ finish write failed");

        let mut doq_len_buf = [0u8; 2];
        doq_recv
            .read_exact(&mut doq_len_buf)
            .await
            .expect("DoQ read length prefix failed");
        let doq_resp_len = u16::from_be_bytes(doq_len_buf) as usize;
        let mut doq_resp_wire = vec![0u8; doq_resp_len];
        doq_recv
            .read_exact(&mut doq_resp_wire)
            .await
            .expect("DoQ read response wire failed");
        assert_eq!(
            &doq_resp_wire[0..2],
            &query_wire[0..2],
            "DoQ Transaction ID mismatch"
        );
        assert_ne!(doq_resp_wire[2] & 0x80, 0, "DoQ QR bit not set to response");
        assert_blocked_answer(&doq_resp_wire);
    }

    // ─── Test 6: DoH3 (DNS-over-HTTP/3, RFC 9114 / RFC 8484) ───────────────────
    {
        let mut doh3_client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        doh3_client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let doh3_quic_client_cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(doh3_client_tls)
                .expect("Failed to build DoH3 QuicClientConfig");
        let doh3_client_cfg = quinn::ClientConfig::new(Arc::new(doh3_quic_client_cfg));

        let mut doh3_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("Failed to create DoH3 client endpoint");
        doh3_endpoint.set_default_client_config(doh3_client_cfg);

        let doh3_conn = doh3_endpoint
            .connect(
                format!("127.0.0.1:{}", doh3_port).parse().unwrap(),
                "localhost",
            )
            .expect("DoH3 connect initiation failed")
            .await
            .expect("DoH3 QUIC handshake failed");

        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(doh3_conn))
            .await
            .expect("H3 client handshake failed");
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        let doh3_req = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://localhost:{}/dns-query", doh3_port))
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())
            .unwrap();
        let mut req_stream = send_request
            .send_request(doh3_req)
            .await
            .expect("H3 send_request failed");
        req_stream
            .send_data(bytes::Bytes::from(query_wire.clone()))
            .await
            .expect("H3 send_data failed");
        req_stream.finish().await.expect("H3 finish stream failed");

        let doh3_resp = req_stream
            .recv_response()
            .await
            .expect("H3 recv_response failed");
        assert_eq!(doh3_resp.status(), http::StatusCode::OK);

        let mut doh3_body = Vec::new();
        while let Ok(Some(mut chunk)) = req_stream.recv_data().await {
            use bytes::Buf;
            doh3_body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert!(
            !doh3_body.is_empty(),
            "DoH3 response body wire format was empty"
        );
        assert_eq!(
            &doh3_body[0..2],
            &query_wire[0..2],
            "DoH3 Transaction ID mismatch"
        );
        assert_ne!(doh3_body[2] & 0x80, 0, "DoH3 QR bit not set to response");
        assert_blocked_answer(&doh3_body);

        let json_request = http::Request::builder()
            .uri(format!(
                "https://localhost:{doh3_port}/resolve?name=e2e-blocked.test&type=A"
            ))
            .body(())
            .unwrap();
        let mut json_stream = send_request.send_request(json_request).await.unwrap();
        json_stream.finish().await.unwrap();
        assert_eq!(
            json_stream.recv_response().await.unwrap().status(),
            http::StatusCode::OK
        );
        let mut json_body = Vec::new();
        while let Some(mut chunk) = json_stream.recv_data().await.unwrap() {
            use bytes::Buf;
            json_body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        let json: serde_json::Value = serde_json::from_slice(&json_body).unwrap();
        assert_eq!(json["Answer"][0]["data"], "0.0.0.0");

        let denied_request = http::Request::builder()
            .uri(format!("https://unlisted.e2e.test:{doh3_port}/dns-query"))
            .body(())
            .unwrap();
        let mut denied_stream = send_request.send_request(denied_request).await.unwrap();
        denied_stream.finish().await.unwrap();
        assert_eq!(
            denied_stream.recv_response().await.unwrap().status(),
            http::StatusCode::NOT_FOUND
        );

        let oversized_request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://localhost:{doh3_port}/dns-query"))
            .body(())
            .unwrap();
        let mut oversized_stream = send_request.send_request(oversized_request).await.unwrap();
        oversized_stream
            .send_data(bytes::Bytes::from(vec![0; 65536]))
            .await
            .unwrap();
        oversized_stream.finish().await.unwrap();
        assert_eq!(
            oversized_stream.recv_response().await.unwrap().status(),
            http::StatusCode::PAYLOAD_TOO_LARGE
        );

        let admin_client = req_client.clone();
        let base_url = format!("https://127.0.0.1:{doh_port}");
        let session = admin_client
            .post(format!("{base_url}/api/session"))
            .bearer_auth("test-master-key")
            .send()
            .await
            .unwrap();
        assert_eq!(session.status(), reqwest::StatusCode::NO_CONTENT);
        let cookie = session.headers()["set-cookie"].to_str().unwrap();
        assert!(cookie.contains("HttpOnly; Secure; SameSite=Strict"));
        assert!(!cookie.contains("test-master-key"));
        let cookie = cookie.split(';').next().unwrap();
        let dashboard = admin_client
            .get(format!("{base_url}/dashboard"))
            .header("cookie", cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!dashboard.contains("test-master-key"));
        for (csrf, status) in [(false, 401), (true, 200)] {
            let mut request = admin_client
                .get(format!("{base_url}/api/system/update/runtime"))
                .header("cookie", cookie);
            if csrf {
                request = request.header("x-amardns-session", "1");
            }
            assert_eq!(request.send().await.unwrap().status().as_u16(), status);
        }

        let mode_url = format!("https://127.0.0.1:{doh_port}/api/settings/dns-mode");
        for (mode, status) in [
            ("private", reqwest::StatusCode::OK),
            ("unknown", reqwest::StatusCode::BAD_REQUEST),
        ] {
            let response = admin_client
                .post(&mode_url)
                .bearer_auth("test-master-key")
                .json(&serde_json::json!({ "mode": mode }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), status);
        }
        for (token, expected) in [
            (None, http::StatusCode::FORBIDDEN),
            (Some("Bearer test-master-key"), http::StatusCode::OK),
        ] {
            let mut request = http::Request::builder()
                .method(http::Method::POST)
                .header("content-type", "application/dns-message")
                .uri(format!("https://localhost:{doh3_port}/dns-query"));
            if let Some(token) = token {
                request = request.header("authorization", token);
            }
            let mut stream = send_request
                .send_request(request.body(()).unwrap())
                .await
                .unwrap();
            stream
                .send_data(bytes::Bytes::from(query_wire.clone()))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), expected);
            if expected == http::StatusCode::OK {
                assert_eq!(response.headers()["cache-control"], "private, no-store");
            }
        }
    }

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query_wire, ("127.0.0.1", udp_port))
        .await
        .unwrap();
    let mut reply = [0u8; 512];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(len >= 12);
    assert_eq!(reply[3] & 0x0f, 5, "Private mode must refuse plain DNS");

    // Clean teardown across all servers
    state.trigger_shutdown();
    drop(req_client);
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
        }
        doq_task.await.unwrap().unwrap();
        doh3_task.await.unwrap().unwrap();
    })
    .await
    .expect("listeners must shut down");
}
