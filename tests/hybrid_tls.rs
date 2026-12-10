#![cfg(feature = "hybrid-tls")]

use amardns::server::tls::{
    DynamicCertResolver, create_dynamic_doh_server_config, create_dynamic_doh3_server_config,
    create_dynamic_doq_server_config, create_dynamic_dot_server_config,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use std::{net::SocketAddr, process::Command, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::rustls::{
    self, ClientConfig, NamedGroup, RootCertStore, ServerConfig, crypto,
    pki_types::PrivatePkcs8KeyDer, sign::CertifiedKey,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[test]
fn hybrid_negotiation() {
    // The TLS provider is installed once per process. Exercise both startup configurations.
    if std::env::var_os("AMARDNS_TEST_TLS_CHILD").is_none() {
        for mode in ["false", "true"] {
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hybrid_negotiation", "--nocapture"])
                .env("AMARDNS_TEST_TLS_CHILD", "1")
                .env("HYBRID_TLS", mode)
                .status()
                .unwrap();
            assert!(result.success(), "HYBRID_TLS={mode}");
        }
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(25), check_protocols())
                .await
                .unwrap()
        });
}

#[allow(
    deprecated,
    reason = "Exercise compatibility with classical ring clients"
)]
async fn check_protocols() {
    let hybrid = amardns::http_client::hybrid_tls_requested();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let certified = CertifiedKey::from_der(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        &crypto::ring::default_provider(),
    )
    .unwrap();
    let resolver = Arc::new(DynamicCertResolver::new(Arc::new(certified)));
    let configs = [
        (
            "dot",
            create_dynamic_dot_server_config(resolver.clone()).unwrap(),
        ),
        (
            "h2",
            create_dynamic_doh_server_config(resolver.clone()).unwrap(),
        ),
        (
            "doq",
            create_dynamic_doq_server_config(resolver.clone()).unwrap(),
        ),
        ("h3", create_dynamic_doh3_server_config(resolver).unwrap()),
    ];
    for (alpn, server) in configs {
        let offers_hybrid = server
            .crypto_provider()
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768);
        assert_eq!(offers_hybrid, hybrid);
        for legacy in [false, true] {
            let expected = if hybrid && !legacy {
                NamedGroup::X25519MLKEM768
            } else {
                NamedGroup::X25519
            };
            let mut provider = if legacy {
                crypto::ring::default_provider()
            } else {
                crypto::aws_lc_rs::default_provider()
            };
            if matches!(alpn, "doq" | "h3") {
                // Quinn exposes ALPN but not the negotiated group. Offering exactly one
                // group makes a verified successful QUIC handshake conclusive.
                provider.kx_groups.retain(|group| group.name() == expected);
                assert_eq!(provider.kx_groups.len(), 1);
            }
            let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            client.alpn_protocols = vec![alpn.as_bytes().to_vec()];
            if matches!(alpn, "doq" | "h3") {
                check_quic(server.clone(), client, alpn).await;
                println!("HYBRID_TLS={hybrid} legacy={legacy} {alpn} negotiated {expected:?}");
            } else {
                let group = check_tcp(server.clone(), client, alpn).await;
                if hybrid && !legacy {
                    assert_eq!(group, NamedGroup::X25519MLKEM768);
                } else {
                    assert!(
                        crypto::ring::default_provider()
                            .kx_groups
                            .iter()
                            .any(|classical| classical.name() == group)
                    );
                }
                println!("HYBRID_TLS={hybrid} legacy={legacy} {alpn} negotiated {group:?}");
            }
        }
    }
}

async fn check_tcp(server: Arc<ServerConfig>, client: ClientConfig, alpn: &str) -> NamedGroup {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(server).accept(stream).await.unwrap();
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        stream.write_all(b"ok").await.unwrap();
        group
    };
    let connect = async {
        let stream = TcpStream::connect(addr).await.unwrap();
        let mut stream = TlsConnector::from(Arc::new(client))
            .connect("localhost".try_into().unwrap(), stream)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn.as_bytes()));
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        let mut reply = [0; 2];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        group
    };
    let (server_group, client_group) = tokio::join!(accept, connect);
    assert_eq!(server_group, client_group);
    server_group
}

async fn check_quic(server: Arc<ServerConfig>, client: ClientConfig, alpn: &str) {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server).unwrap())),
        addr,
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client(addr).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client).unwrap(),
    )));
    let (server_conn, client_conn) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        endpoint
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
    );
    for conn in [server_conn, client_conn.unwrap()] {
        let handshake = conn
            .handshake_data()
            .unwrap()
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .unwrap();
        assert_eq!(handshake.protocol.as_deref(), Some(alpn.as_bytes()));
    }
}
