//! Read-only QUIC/TLS certificate inspection, independent of the host OpenSSL CLI.
use quinn::{crypto::rustls::QuicClientConfig, rustls, ClientConfig, Endpoint};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};

pub async fn fingerprint(addr: &str, sni: &str) -> Result<String, String> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        return Err(format!(
            "no usable system trust anchors: {:?}",
            native.errors
        ));
    }
    fingerprint_with_roots(addr, sni, roots).await
}

async fn fingerprint_with_roots(
    addr: &str,
    sni: &str,
    roots: rustls::RootCertStore,
) -> Result<String, String> {
    let remote: SocketAddr = addr
        .parse()
        .map_err(|e| format!("invalid QUIC address: {e}"))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let bind = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut endpoint = Endpoint::client(bind.parse().unwrap()).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(crypto)));
    let result = async {
        let connecting = endpoint.connect(remote, sni).map_err(|e| e.to_string())?;
        let connection = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .map_err(|_| "QUIC handshake timed out (5s)".to_string())?
            .map_err(|e| e.to_string())?;
        // Rustls has already verified the chain, validity period and DNS name here.
        let identity = connection
            .peer_identity()
            .ok_or("QUIC peer certificate missing")?;
        let chain = identity
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .map_err(|_| "unexpected QUIC peer identity".to_string())?;
        let cert = chain.first().ok_or("empty QUIC peer certificate chain")?;
        let fingerprint = hex::encode(Sha256::digest(cert.as_ref()));
        connection.close(0u32.into(), b"certificate inspection complete");
        Ok(fingerprint)
    }
    .await;
    endpoint.close(0u32.into(), b"certificate inspection complete");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn real_quic_validates_chain_name_and_leaf_fingerprint() {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let dir = std::env::temp_dir().join(format!("np-quic-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
                dir.join("key.pem").to_str().unwrap(),
                "-out",
                dir.join("cert.der").to_str().unwrap(),
                "-outform",
                "DER",
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let output = std::process::Command::new("openssl")
            .args([
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                dir.join("key.pem").to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                dir.join("key.der").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let cert = CertificateDer::from(std::fs::read(dir.join("cert.der")).unwrap());
        let key = PrivatePkcs8KeyDer::from(std::fs::read(dir.join("key.der")).unwrap());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let server = Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let acceptor = server.clone();
        let worker = tokio::spawn(async move {
            while let Some(incoming) = acceptor.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        conn.closed().await;
                    }
                });
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let expected = hex::encode(Sha256::digest(cert.as_ref()));
        assert_eq!(
            fingerprint_with_roots(&addr, "localhost", roots.clone())
                .await
                .unwrap(),
            expected
        );
        assert!(fingerprint_with_roots(&addr, "wrong.example", roots)
            .await
            .is_err());
        assert!(
            fingerprint_with_roots(&addr, "localhost", rustls::RootCertStore::empty())
                .await
                .is_err()
        );
        server.close(0u32.into(), b"test complete");
        worker.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an explicitly configured live QUIC endpoint and expected leaf fingerprint"]
    async fn live_quic_matches_expected_certificate() {
        let addr = std::env::var("NP_QUIC_TEST_ADDR").expect("NP_QUIC_TEST_ADDR");
        let sni = std::env::var("NP_QUIC_TEST_SNI").expect("NP_QUIC_TEST_SNI");
        let expected = std::env::var("NP_QUIC_TEST_FINGERPRINT").expect("NP_QUIC_TEST_FINGERPRINT");
        assert_eq!(
            fingerprint(&addr, &sni).await.unwrap(),
            expected.to_ascii_lowercase()
        );
    }
}
