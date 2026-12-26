//! TLS plumbing for intercepted connections: one crypto provider, the host's trust store for
//! verifying real upstreams, and the client config used to re-encrypt.

use std::sync::{Arc, OnceLock};

use rustls::client::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::{RootCertStore, ServerConfig};

pub fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
];

/// Roots for upstream verification: `SSL_CERT_FILE` if set (as OpenSSL does), else the
/// distribution bundle, else the Mozilla roots compiled in.
pub fn upstream_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let files: Vec<String> = match std::env::var("SSL_CERT_FILE") {
        Ok(f) if !f.is_empty() => vec![f],
        _ => SYSTEM_BUNDLES.iter().map(|s| s.to_string()).collect(),
    };
    for f in files {
        if let Ok(pem) = std::fs::read(&f) {
            let (added, _) = roots.add_parsable_certificates(crate::ca::pem_certs(&pem));
            if added > 0 {
                return roots;
            }
        }
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

pub fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    let mut c = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// A server config for tests and fakes: `chain` + PKCS#8 `key`.
pub fn server_config(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut c = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(c))
}

#[test]
fn upstream_requires_both_trusted_authority_and_matching_name() {
    use rustls::{ClientConnection, ServerConnection};
    let dir = std::env::temp_dir().join(format!("pocket-upstream-{}", std::process::id()));
    let ca = crate::ca::Ca::load_or_create(&dir).unwrap();
    let server = ca.server_config("login.example").unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der().clone()).unwrap();
    let handshake = |roots, name: &'static str| {
        let mut c = ClientConnection::new(client_config(roots), name.try_into().unwrap()).unwrap();
        let mut s = ServerConnection::new(server.clone()).unwrap();
        let mut hello = vec![];
        c.write_tls(&mut hello).unwrap();
        s.read_tls(&mut hello.as_slice()).unwrap();
        s.process_new_packets().unwrap();
        let mut answer = vec![];
        s.write_tls(&mut answer).unwrap();
        c.read_tls(&mut answer.as_slice()).unwrap();
        c.process_new_packets().map(|_| !c.is_handshaking())
    };
    assert!(handshake(roots.clone(), "login.example").unwrap());
    assert!(handshake(roots, "wrong.example").is_err());
    assert!(handshake(RootCertStore::empty(), "login.example").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
