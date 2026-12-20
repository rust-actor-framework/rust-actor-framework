//! Mandatory-verification `tokio-rustls` TLS/mTLS transport layer (PKCS8 PEM,
//! strict X.509 certificate chain & IP SAN verification, zero bypass APIs).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use crate::config::{
    TlsCaBundle, TlsClientConfig, TlsClientConfigKind, TlsServerConfig, TlsServerConfigKind,
};
use crate::error::{ActorError, ErrorCode};
use crate::remote::transport::TransportStream;

/// Resolves the process-level `rustls` [`CryptoProvider`] if installed by the
/// application, falling back cleanly to `aws-lc-rs` so multi-provider dev
/// graphs (e.g. `rcgen` pulling `ring`) never panic.
fn resolve_crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()))
}

fn build_root_store(bundle: &TlsCaBundle) -> Result<Arc<RootCertStore>, ActorError> {
    if let Some(cached) = bundle.cached_root_store().get() {
        return Ok(Arc::clone(cached));
    }
    let mut store = RootCertStore::empty();
    let (added, ignored) = store.add_parsable_certificates(bundle.certs().iter().cloned());
    if added == 0 {
        return Err(ActorError::with_message(
            ErrorCode::InvalidArgument,
            format!("TLS CA bundle contained zero usable root certificates (ignored={ignored})"),
        ));
    }
    let built = Arc::new(store);
    let _ = bundle.cached_root_store().set(Arc::clone(&built));
    Ok(bundle.cached_root_store().get().map_or(built, Arc::clone))
}

/// Builds an immutable [`TlsAcceptor`] from [`TlsServerConfig`].
///
/// When `client_ca` is `Some`, enforces mandatory mutual TLS (mTLS) client
/// certificate verification. Applies ALPN protocols (`["raf/1"]` by default)
/// or preserves a custom [`ServerConfig`] supplied via `from_rustls`.
#[allow(dead_code)]
pub(crate) fn build_tls_acceptor(cfg: &TlsServerConfig) -> Result<TlsAcceptor, ActorError> {
    match &cfg.kind {
        TlsServerConfigKind::Custom {
            config,
            mutator_error,
        } => {
            if let Some(msg) = mutator_error {
                return Err(ActorError::with_message(ErrorCode::InvalidArgument, *msg));
            }
            Ok(TlsAcceptor::from(Arc::clone(config)))
        }
        TlsServerConfigKind::Standard {
            identity,
            client_ca,
            alpn_protocols,
        } => {
            let provider = resolve_crypto_provider();
            let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|err| {
                    ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!("failed to initialize TLS server protocol versions: {err}"),
                    )
                })?;

            let builder = match client_ca {
                Some(client_ca) => {
                    let roots = build_root_store(client_ca)?;
                    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider)
                        .build()
                        .map_err(|err| {
                            ActorError::with_message(
                                ErrorCode::InvalidArgument,
                                format!("failed to build mTLS client verifier: {err}"),
                            )
                        })?;
                    builder.with_client_cert_verifier(verifier)
                }
                None => builder.with_no_client_auth(),
            };

            let (certs, key) = identity.clone_parts_internal();
            let mut server_config = builder.with_single_cert(certs, key).map_err(|err| {
                ActorError::with_message(
                    ErrorCode::InvalidArgument,
                    format!("invalid server TLS certificate/key pair: {err}"),
                )
            })?;
            server_config.alpn_protocols = alpn_protocols.clone();

            Ok(TlsAcceptor::from(Arc::new(server_config)))
        }
    }
}

/// Builds (or returns the cached) immutable [`ClientConfig`] from [`TlsClientConfig`].
///
/// Certificate chain and SAN (`DnsName` or `IpAddress`) verification are
/// **unconditionally enabled** (RAF intentionally exposes no API to skip TLS
/// verification). Applies ALPN protocols (`["raf/1"]` by default) or preserves
/// a custom [`ClientConfig`] supplied via `from_rustls`.
#[allow(dead_code)]
pub(crate) fn build_tls_client_config(
    cfg: &TlsClientConfig,
) -> Result<Arc<ClientConfig>, ActorError> {
    match &cfg.kind {
        TlsClientConfigKind::Custom {
            config,
            mutator_error,
        } => {
            if let Some(msg) = mutator_error {
                return Err(ActorError::with_message(ErrorCode::InvalidArgument, *msg));
            }
            Ok(Arc::clone(config))
        }
        TlsClientConfigKind::Standard(std_cfg) => {
            if let Some(cached) = std_cfg.cached_config.get() {
                return Ok(Arc::clone(cached));
            }
            let provider = resolve_crypto_provider();
            let roots = build_root_store(&std_cfg.root_ca)?;

            let builder = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| {
                    ActorError::with_message(
                        ErrorCode::InvalidArgument,
                        format!("failed to initialize TLS client protocol versions: {err}"),
                    )
                })?
                .with_root_certificates(roots);

            let mut client_config = match &std_cfg.identity {
                Some(identity) => {
                    let (certs, key) = identity.clone_parts_internal();
                    builder.with_client_auth_cert(certs, key).map_err(|err| {
                        ActorError::with_message(
                            ErrorCode::InvalidArgument,
                            format!("invalid client mTLS certificate/key pair: {err}"),
                        )
                    })?
                }
                None => builder.with_no_client_auth(),
            };
            client_config.alpn_protocols = std_cfg.alpn_protocols.clone();

            let built = Arc::new(client_config);
            let _ = std_cfg.cached_config.set(Arc::clone(&built));
            Ok(std_cfg.cached_config.get().map_or(built, Arc::clone))
        }
    }
}

/// Builds an immutable [`TlsConnector`] from [`TlsClientConfig`].
#[allow(dead_code)]
pub(crate) fn build_tls_connector(cfg: &TlsClientConfig) -> Result<TlsConnector, ActorError> {
    Ok(TlsConnector::from(build_tls_client_config(cfg)?))
}

/// Resolves the [`ServerName`] for TLS SNI and SAN verification:
/// 1. Explicit `explicit_server_name` (`DnsName` or IP literal) if provided.
/// 2. Target hostname `target_host` (from `tls_host` or `WireActorRef` `FLAG_HOST_ADDR`).
/// 3. Fallback concrete `peer_ip` (`ServerName::IpAddress`) for pure IP connections.
pub(crate) fn resolve_server_name(
    explicit_server_name: Option<&str>,
    target_host: Option<&str>,
    peer_ip: IpAddr,
) -> Result<ServerName<'static>, ActorError> {
    if let Some(name) = explicit_server_name {
        return ServerName::try_from(name.to_owned()).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("invalid TLS server_name `{name}`: {err}"),
            )
        });
    }
    if let Some(host) = target_host {
        return ServerName::try_from(host.to_owned()).map_err(|err| {
            ActorError::with_message(
                ErrorCode::InvalidArgument,
                format!("invalid TLS target host `{host}`: {err}"),
            )
        });
    }
    Ok(ServerName::IpAddress(peer_ip.into()))
}

/// Performs a bounded server-side TLS/mTLS handshake on `stream`.
#[allow(dead_code)]
pub(crate) async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    timeout: Duration,
) -> Result<TransportStream, ActorError> {
    let tls = tokio::time::timeout(timeout, acceptor.accept(stream))
        .await
        .map_err(|_| {
            ActorError::with_message(
                ErrorCode::ConnectionTimeout,
                format!("server TLS handshake timed out after {timeout:?}"),
            )
        })?
        .map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("server TLS handshake failed: {err}"),
            )
        })?;
    Ok(TransportStream::Tls(Box::new(TlsStream::Server(tls))))
}

/// Performs a bounded client-side TLS/mTLS handshake on `stream`, strictly
/// verifying the peer server certificate chain AND SAN (`DnsName` or `IpAddress`)
/// against `server_name`.
#[allow(dead_code)]
pub(crate) async fn connect_tls(
    connector: &TlsConnector,
    stream: TcpStream,
    server_name: ServerName<'static>,
    timeout: Duration,
) -> Result<TransportStream, ActorError> {
    let label = format!("{server_name:?}");
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| {
            ActorError::with_message(
                ErrorCode::ConnectionTimeout,
                format!("client TLS handshake to {label} timed out after {timeout:?}"),
            )
        })?
        .map_err(|err| {
            ActorError::with_message(
                ErrorCode::RemoteLinkUnreachable,
                format!("client TLS handshake to {label} failed: {err}"),
            )
        })?;
    Ok(TransportStream::Tls(Box::new(TlsStream::Client(tls))))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
    };
    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::config::TlsIdentity;
    use crate::remote::transport::{bind_tcp_listener, configure_tcp_stream, connect_tcp};

    struct TestPki {
        ca_cert: Certificate,
        ca_key: KeyPair,
        ca_pem: String,
    }

    impl TestPki {
        fn new(common_name: &str) -> Self {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let mut dn = DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, common_name);
            params.distinguished_name = dn;
            let ca_key = KeyPair::generate().unwrap();
            let ca_cert = params.self_signed(&ca_key).unwrap();
            let ca_pem = ca_cert.pem();
            Self {
                ca_cert,
                ca_key,
                ca_pem,
            }
        }

        fn issue_leaf(
            &self,
            sans: Vec<SanType>,
            eku: ExtendedKeyUsagePurpose,
            expired: bool,
        ) -> (String, String) {
            let mut params = CertificateParams::default();
            params.subject_alt_names = sans;
            params.extended_key_usages = vec![eku];
            if expired {
                params.not_before = date_time_ymd(2020, 1, 1);
                params.not_after = date_time_ymd(2021, 1, 1);
            } else {
                params.not_before = date_time_ymd(2024, 1, 1);
                params.not_after = date_time_ymd(2035, 1, 1);
            }
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_cert = params
                .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
                .unwrap();
            (leaf_cert.pem(), leaf_key.serialize_pem())
        }
    }

    async fn run_tls_pair(
        server_cfg: TlsServerConfig,
        client_cfg: TlsClientConfig,
    ) -> (
        Result<TransportStream, ActorError>,
        Result<TransportStream, ActorError>,
    ) {
        let acceptor = build_tls_acceptor(&server_cfg).unwrap();
        let connector = build_tls_connector(&client_cfg).unwrap();
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            configure_tcp_stream(&tcp).unwrap();
            accept_tls(&acceptor, tcp, Duration::from_secs(5)).await
        });

        let client_tcp = connect_tcp(addr, Duration::from_secs(5)).await.unwrap();
        let server_name = resolve_server_name(client_cfg.server_name(), None, addr.ip()).unwrap();
        let client_res =
            connect_tls(&connector, client_tcp, server_name, Duration::from_secs(5)).await;
        let server_res = server_task.await.unwrap();
        (server_res, client_res)
    }

    #[tokio::test]
    async fn tls_one_way_from_pem_files_and_static_stream_io() {
        let pki = TestPki::new("raf-test-ca");
        let (srv_cert, srv_key) = pki.issue_leaf(
            vec![
                SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                SanType::IpAddress(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            ],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );

        // Load from real temporary PEM files via `tempfile` (SPEC §12.1).
        let mut cert_file = NamedTempFile::new().unwrap();
        cert_file.write_all(srv_cert.as_bytes()).unwrap();
        let mut key_file = NamedTempFile::new().unwrap();
        key_file.write_all(srv_key.as_bytes()).unwrap();
        let mut ca_file = NamedTempFile::new().unwrap();
        ca_file.write_all(pki.ca_pem.as_bytes()).unwrap();

        let srv_id = TlsIdentity::from_pem_file(cert_file.path(), key_file.path()).unwrap();
        let root_ca = TlsCaBundle::from_pem_file(ca_file.path()).unwrap();

        let (srv_res, cli_res) =
            run_tls_pair(TlsServerConfig::new(srv_id), TlsClientConfig::new(root_ca)).await;
        let (mut srv_r, mut srv_w) = srv_res.unwrap().into_split();
        let (mut cli_r, mut cli_w) = cli_res.unwrap().into_split();

        cli_w.write_all(b"ping-over-tls").await.unwrap();
        cli_w.flush().await.unwrap();
        let mut buf = [0u8; 13];
        srv_r.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-over-tls");

        srv_w.write_all(b"pong-over-tls").await.unwrap();
        srv_w.flush().await.unwrap();
        cli_r.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong-over-tls");
    }

    #[tokio::test]
    async fn tls_mtls_succeeds_with_valid_client_cert_and_rejects_missing_client_cert() {
        let pki = TestPki::new("raf-mtls-ca");
        let (srv_cert, srv_key) = pki.issue_leaf(
            vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let (cli_cert, cli_key) = pki.issue_leaf(
            vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ExtendedKeyUsagePurpose::ClientAuth,
            false,
        );

        // 1. Valid mTLS succeeds!
        let srv_cfg = TlsServerConfig::new(
            TlsIdentity::from_pem(srv_cert.as_bytes(), srv_key.as_bytes()).unwrap(),
        )
        .with_client_ca(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap());
        let cli_cfg = TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
            .with_identity(TlsIdentity::from_pem(cli_cert.as_bytes(), cli_key.as_bytes()).unwrap());
        let (srv_res, cli_res) = run_tls_pair(srv_cfg, cli_cfg).await;
        assert!(srv_res.is_ok());
        assert!(cli_res.is_ok());

        // 2. Missing client cert against mTLS server -> server MUST reject!
        let srv_cfg2 = TlsServerConfig::new(
            TlsIdentity::from_pem(srv_cert.as_bytes(), srv_key.as_bytes()).unwrap(),
        )
        .with_client_ca(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap());
        let cli_cfg_no_id =
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap());
        let (srv_res2, cli_res2) = run_tls_pair(srv_cfg2, cli_cfg_no_id).await;
        assert!(srv_res2.is_err());
        // Client may either fail during handshake or on first read after server sends alert.
        if let Ok(mut stream) = cli_res2 {
            let mut b = [0u8; 1];
            assert!(stream.read(&mut b).await.is_err() || stream.read(&mut b).await.unwrap() == 0);
        }
    }

    #[tokio::test]
    async fn tls_rejects_wrong_ca_dns_only_without_ip_san_expired_cert_and_aborted_handshake() {
        let pki = TestPki::new("raf-real-ca");
        let wrong_pki = TestPki::new("raf-untrusted-ca");

        // 1. Wrong CA rejected!
        let (srv_cert, srv_key) = pki.issue_leaf(
            vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let (srv_r1, cli_r1) = run_tls_pair(
            TlsServerConfig::new(
                TlsIdentity::from_pem(srv_cert.as_bytes(), srv_key.as_bytes()).unwrap(),
            ),
            TlsClientConfig::new(TlsCaBundle::from_pem(wrong_pki.ca_pem.as_bytes()).unwrap()),
        )
        .await;
        assert!(cli_r1.is_err());
        assert!(srv_r1.is_err());

        // 2. DNS-only SAN ("localhost") WITHOUT IP SAN (`127.0.0.1`) MUST be rejected!
        let (dns_cert, dns_key) = pki.issue_leaf(
            vec![SanType::DnsName("localhost".try_into().unwrap())],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let (srv_r2, cli_r2) = run_tls_pair(
            TlsServerConfig::new(
                TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
            ),
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap()),
        )
        .await;
        assert!(cli_r2.is_err(), "DNS-only cert without IP SAN must fail");
        assert!(srv_r2.is_err());

        // 3. Expired certificate MUST be rejected!
        let (exp_cert, exp_key) = pki.issue_leaf(
            vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))],
            ExtendedKeyUsagePurpose::ServerAuth,
            true,
        );
        let (srv_r3, cli_r3) = run_tls_pair(
            TlsServerConfig::new(
                TlsIdentity::from_pem(exp_cert.as_bytes(), exp_key.as_bytes()).unwrap(),
            ),
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap()),
        )
        .await;
        assert!(cli_r3.is_err(), "expired server cert must fail");
        assert!(srv_r3.is_err());

        // 4. Aborted handshake (peer drops TCP connection immediately) fails cleanly!
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let dropper = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            drop(tcp);
        });
        let connector = build_tls_connector(&TlsClientConfig::new(
            TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap(),
        ))
        .unwrap();
        let cli_tcp = connect_tcp(addr, Duration::from_secs(5)).await.unwrap();
        let aborted = connect_tls(
            &connector,
            cli_tcp,
            ServerName::IpAddress(addr.ip().into()),
            Duration::from_secs(5),
        )
        .await;
        dropper.await.unwrap();
        assert_eq!(aborted.unwrap_err().code, ErrorCode::RemoteLinkUnreachable);
    }

    #[tokio::test]
    async fn s47_tls_dns_sni_alpn_from_rustls_and_strict_application_id() {
        let pki = TestPki::new("raf-s47-ca");
        let (dns_cert, dns_key) = pki.issue_leaf(
            vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::DnsName("worker-0.raf.local".try_into().unwrap()),
            ],
            ExtendedKeyUsagePurpose::ServerAuth,
            false,
        );
        let (cli_cert, cli_key) = pki.issue_leaf(
            vec![SanType::DnsName("client-a.raf.local".try_into().unwrap())],
            ExtendedKeyUsagePurpose::ClientAuth,
            false,
        );

        // 1. Pure DNS SAN (no IP SAN!) succeeds with explicit `with_server_name("worker-0.raf.local")`
        //    AND negotiates ALPN `b"raf/1"` by default!
        let srv_cfg = TlsServerConfig::new(
            TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
        )
        .with_client_ca(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap());
        assert_eq!(srv_cfg.alpn_protocols(), &[b"raf/1".to_vec()]);
        let cli_cfg = TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
            .with_identity(TlsIdentity::from_pem(cli_cert.as_bytes(), cli_key.as_bytes()).unwrap())
            .with_server_name("worker-0.raf.local");
        assert_eq!(cli_cfg.alpn_protocols(), &[b"raf/1".to_vec()]);
        let (srv_res, cli_res) = run_tls_pair(srv_cfg, cli_cfg).await;
        let srv_stream = srv_res.expect("DNS SAN mTLS server accept");
        let cli_stream = cli_res.expect("DNS SAN mTLS client connect");
        if let TransportStream::Tls(ref tls) = cli_stream {
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"raf/1".as_slice()));
        }
        drop(srv_stream);
        drop(cli_stream);

        // 2. Wrong DNS SAN MUST be rejected!
        let srv_cfg_wrong = TlsServerConfig::new(
            TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
        );
        let cli_cfg_wrong =
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
                .with_server_name("wrong-host.raf.local");
        let (srv_w, cli_w) = run_tls_pair(srv_cfg_wrong, cli_cfg_wrong).await;
        assert!(cli_w.is_err(), "mismatched DNS SAN must fail");
        assert!(srv_w.is_err());

        // 3. Mismatched ALPN (`http/1.1` vs `raf/1`) MUST be rejected at TLS handshake;
        //    empty client ALPN falls back compatibly!
        let srv_alpn = TlsServerConfig::new(
            TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
        );
        let cli_bad_alpn =
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
                .with_server_name("localhost")
                .with_alpn_protocols(vec![b"http/1.1".to_vec()]);
        let (srv_a, cli_a) = run_tls_pair(srv_alpn, cli_bad_alpn).await;
        assert!(srv_a.is_err() || cli_a.is_err(), "ALPN mismatch must fail");

        let srv_alpn2 = TlsServerConfig::new(
            TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
        );
        let cli_no_alpn =
            TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
                .with_server_name("localhost")
                .with_alpn_protocols(Vec::new());
        let (srv_compat, cli_compat) = run_tls_pair(srv_alpn2, cli_no_alpn).await;
        assert!(srv_compat.is_ok());
        assert!(cli_compat.is_ok());

        // 4. `from_rustls` escape hatch on BOTH server & client!
        let provider = resolve_crypto_provider();
        let srv_id = TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap();
        let (s_certs, s_key) = srv_id.into_parts();
        let mut raw_srv = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(s_certs, s_key)
            .unwrap();
        raw_srv.alpn_protocols = vec![b"raf-custom/2".to_vec()];

        let roots =
            build_root_store(&TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap()).unwrap();
        let mut raw_cli = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        raw_cli.alpn_protocols = vec![b"raf-custom/2".to_vec()];

        let (srv_custom, cli_custom) = run_tls_pair(
            TlsServerConfig::from_rustls(Arc::new(raw_srv)),
            TlsClientConfig::from_rustls(Arc::new(raw_cli)).with_server_name("localhost"),
        )
        .await;
        assert!(srv_custom.is_ok());
        if let TransportStream::Tls(ref tls) = cli_custom.unwrap() {
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"raf-custom/2".as_slice())
            );
        }

        // 5. Full 3-node ActorSystem DNS SAN TLS (`tls_host("localhost")` +
        //    third-node lazy TLS connect using `with_advertised_host("localhost", 0)`)
        //    AND `require_application_id_on_open` / `production_defaults` guard!
        use crate::config::{ActorSystemConfig, ConnectConfig, ListenConfig};
        use crate::id::{ApplicationId, DeterministicIdentityGenerator};
        use crate::runtime::ActorSystem;

        // 5a. `production_defaults(ApplicationId::DEFAULT)` rejects `open()`!
        let strict_default_sys = ActorSystem::new(ActorSystemConfig::production_defaults(
            ApplicationId::DEFAULT,
        ))
        .unwrap();
        let err = strict_default_sys
            .open(ListenConfig::tcp(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0,
            )))
            .await
            .expect_err("require_application_id_on_open must reject ApplicationId::DEFAULT");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        strict_default_sys.shutdown().await.unwrap();

        // 5b. Non-default ApplicationId with `production_defaults` + DNS SAN TLS succeeds!
        let mut cfg_srv = ActorSystemConfig::production_defaults(ApplicationId::new(0x5470));
        cfg_srv.node_id_generator = Some(DeterministicIdentityGenerator::new(711, 7101).into_arc());
        let mut cfg_cli = ActorSystemConfig::production_defaults(ApplicationId::new(0x5470));
        cfg_cli.node_id_generator = Some(DeterministicIdentityGenerator::new(712, 7102).into_arc());
        let srv_sys = ActorSystem::new(cfg_srv).unwrap();
        let cli_sys = ActorSystem::new(cfg_cli).unwrap();

        let srv_tls = TlsServerConfig::new(
            TlsIdentity::from_pem(dns_cert.as_bytes(), dns_key.as_bytes()).unwrap(),
        )
        .with_client_ca(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap());
        let ep = srv_sys
            .open(
                ListenConfig::tls(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), srv_tls)
                    .with_advertised_host("localhost", 0),
            )
            .await
            .expect("open TLS with DNS advertised_host");

        // Automatic DNS SNI derived from `ConnectConfig::tls_host("localhost", port)`!
        let cli_tls = TlsClientConfig::new(TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap())
            .with_identity(TlsIdentity::from_pem(cli_cert.as_bytes(), cli_key.as_bytes()).unwrap());
        let peer = cli_sys
            .connect(ConnectConfig::tls_host(
                "localhost",
                ep.addr.port(),
                cli_tls,
            ))
            .await
            .expect("tls_host(localhost) auto DNS SNI mTLS connect must succeed");
        assert_eq!(peer, srv_sys.node_id());

        cli_sys.shutdown().await.unwrap();
        srv_sys.shutdown().await.unwrap();
    }

    #[cfg(feature = "tls-native-roots")]
    #[test]
    fn s47_tls_native_roots_loads_os_trust_store_without_panic() {
        // On standard Linux hosts `/etc/ssl/certs` exists and loads > 0 certs;
        // on minimal chroot hosts without OS CAs it must still return a clean
        // `ErrorCode::InvalidArgument` rather than panicking.
        match TlsClientConfig::with_native_roots() {
            Ok(cfg) => {
                assert_eq!(cfg.alpn_protocols(), &[b"raf/1".to_vec()]);
                assert!(build_tls_connector(&cfg).is_ok());
            }
            Err(err) => {
                assert_eq!(err.code, ErrorCode::InvalidArgument);
            }
        }
    }

    #[test]
    fn io_p4_tls_ca_bundle_and_client_config_cache_reuse_arc_and_invalidate_on_mutation() {
        let pki = TestPki::new("io-p4-ca");
        let ca1 = TlsCaBundle::from_pem(pki.ca_pem.as_bytes()).unwrap();
        let ca2 = ca1.clone();

        let cli1 = TlsClientConfig::new(ca1.clone());
        let built1 = cli1.build_rustls_config().unwrap();
        let built1_again = cli1.build_rustls_config().unwrap();
        assert!(
            Arc::ptr_eq(&built1, &built1_again),
            "IO-P4: repeated build_rustls_config on same TlsClientConfig must reuse cached Arc"
        );

        let store1 = ca1.cached_root_store().get().expect("root store cached");
        let store2 = ca2
            .cached_root_store()
            .get()
            .expect("cloned TlsCaBundle must share cached RootCertStore");
        assert!(
            Arc::ptr_eq(store1, store2),
            "IO-P4: cloned TlsCaBundle must share parsed RootCertStore without re-parsing"
        );

        // Mutating ALPN invalidates cached ClientConfig and produces a fresh config.
        let cli_mut = cli1.with_alpn_protocols(vec![b"custom/2".to_vec()]);
        let built_mut = cli_mut.build_rustls_config().unwrap();
        assert!(!Arc::ptr_eq(&built1, &built_mut));
        assert_eq!(built_mut.alpn_protocols, vec![b"custom/2".to_vec()]);
    }
}
