#![cfg(all(feature = "macros", feature = "io"))]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
#[cfg(feature = "tls")]
use raf::io::IoCloseReason;
use raf::io::{
    ConnId, LengthEndian, ReadControlHandle, ReadPolicy, TcpClient, TcpConnConfig, TcpConnEvent,
    TcpServer, TcpServerConfig, TcpServerEvent, TcpWriterHandle, UdpConfig, UdpEndpoint, UdpEvent,
    UdpHandle,
};
use raf::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

// ── 1. Centralized Broker Multi-Client Echo & Strict NewConnection-Before-Data ─

#[derive(Clone, Debug)]
struct BrokerEv(TcpServerEvent);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.test.s51.broker")]
enum BrokerProto {
    Event(BrokerEv),
}

struct EchoBrokerActor {
    writers: HashMap<ConnId, TcpWriterHandle>,
    order_violations: Arc<AtomicUsize>,
    acceptor_closed: Arc<AtomicBool>,
    acceptor_notify: Arc<Notify>,
}

impl Actor for EchoBrokerActor {
    type Protocol = BrokerProto;
}

impl BrokerProtoHandler for EchoBrokerActor {
    fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: BrokerEv) {
        match msg.0 {
            TcpServerEvent::NewConnection {
                conn_id, writer, ..
            } => {
                self.writers.insert(conn_id, writer);
            }
            TcpServerEvent::Data { conn_id, data } => {
                if let Some(writer) = self.writers.get(&conn_id) {
                    let _ = writer.try_write(data);
                } else {
                    self.order_violations.fetch_add(1, Ordering::SeqCst);
                }
            }
            TcpServerEvent::Closed { conn_id, .. } => {
                self.writers.remove(&conn_id);
            }
            TcpServerEvent::AcceptorClosed { .. } => {
                self.acceptor_closed.store(true, Ordering::SeqCst);
                self.acceptor_notify.notify_waiters();
            }
            TcpServerEvent::WriteAck { .. } | TcpServerEvent::Passivated { .. } => {}
        }
    }
}

#[tokio::test]
async fn s51_tcp_server_broker_multi_client_echo_and_new_conn_before_data() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let order_violations = Arc::new(AtomicUsize::new(0));
    let acceptor_closed = Arc::new(AtomicBool::new(false));
    let acceptor_notify = Arc::new(Notify::new());

    let broker = sys
        .spawn_ready(EchoBrokerActor {
            writers: HashMap::new(),
            order_violations: Arc::clone(&order_violations),
            acceptor_closed: Arc::clone(&acceptor_closed),
            acceptor_notify: Arc::clone(&acceptor_notify),
        })
        .await
        .unwrap();

    let server_cfg = TcpServerConfig {
        conn: TcpConnConfig {
            read_policy: ReadPolicy::LengthPrefixed {
                header_bytes: 4,
                max_frame_len: 1024,
                endian: LengthEndian::Big,
                include_header: true,
            },
            start_halted: false,
            ..TcpConnConfig::default()
        },
        ..TcpServerConfig::default()
    };

    let server = TcpServer::bind_broker(&sys, server_cfg, broker, BrokerEv)
        .await
        .unwrap();
    let server_addr = server.local_addr();

    let mut tasks = Vec::new();
    for client_idx in 0..16usize {
        tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(server_addr).await.unwrap();
            for seq in 0..8u32 {
                let body = format!("client-{client_idx}-msg-{seq}");
                let mut frame = Vec::with_capacity(4 + body.len());
                frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
                frame.extend_from_slice(body.as_bytes());
                stream.write_all(&frame).await.unwrap();

                let mut resp = vec![0u8; frame.len()];
                stream.read_exact(&mut resp).await.unwrap();
                assert_eq!(resp, frame);
            }
            stream.shutdown().await.unwrap();
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }

    // All 16 connections closed cleanly -> active_connections returns to 0!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.active_connections() > 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(order_violations.load(Ordering::SeqCst), 0);

    // Explicit `server.close()` must emit `AcceptorClosed`.
    server.close();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
    while !acceptor_closed.load(Ordering::SeqCst) {
        assert!(tokio::time::Instant::now() < deadline2);
        let _ = tokio::time::timeout(Duration::from_millis(50), acceptor_notify.notified()).await;
    }

    sys.shutdown().await.unwrap();
}

// ── 2. Centralized Broker Dynamic `configure_read` Header -> Body Switching ────

struct DynConnState {
    writer: TcpWriterHandle,
    read_control: ReadControlHandle,
    expecting_header: bool,
}

struct DynamicFramingBroker {
    conns: HashMap<ConnId, DynConnState>,
}

impl Actor for DynamicFramingBroker {
    type Protocol = BrokerProto;
}

impl BrokerProtoHandler for DynamicFramingBroker {
    fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: BrokerEv) {
        match msg.0 {
            TcpServerEvent::NewConnection {
                conn_id,
                writer,
                read_control,
                ..
            } => {
                // Connection starts halted -> arm 1st 4-byte header read!
                read_control.configure_read(ReadPolicy::Exactly(4));
                read_control.trigger_n(1);
                self.conns.insert(
                    conn_id,
                    DynConnState {
                        writer,
                        read_control,
                        expecting_header: true,
                    },
                );
            }
            TcpServerEvent::Data { conn_id, data } => {
                if let Some(st) = self.conns.get_mut(&conn_id) {
                    if st.expecting_header {
                        let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                        st.expecting_header = false;
                        st.read_control.configure_read(ReadPolicy::Exactly(len));
                        st.read_control.trigger_n(1);
                    } else {
                        let _ = st.writer.try_write(data);
                        st.expecting_header = true;
                        st.read_control.configure_read(ReadPolicy::Exactly(4));
                        st.read_control.trigger_n(1);
                    }
                }
            }
            TcpServerEvent::Closed { conn_id, .. } => {
                self.conns.remove(&conn_id);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn s51_tcp_server_broker_dynamic_configure_read_protocol_switch() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let broker = sys
        .spawn_ready(DynamicFramingBroker {
            conns: HashMap::new(),
        })
        .await
        .unwrap();

    let cfg = TcpServerConfig {
        conn: TcpConnConfig {
            read_policy: ReadPolicy::Exactly(4),
            start_halted: true,
            ..TcpConnConfig::default()
        },
        ..TcpServerConfig::default()
    };
    let server = TcpServer::bind_broker(&sys, cfg, broker, BrokerEv)
        .await
        .unwrap();

    let mut client = TcpStream::connect(server.local_addr()).await.unwrap();
    let payloads = ["a", "hello", "rust-actor-framework", "0123456789", "ok"];
    let mut coalesced = Vec::new();
    for p in payloads {
        coalesced.extend_from_slice(&(p.len() as u32).to_be_bytes());
        coalesced.extend_from_slice(p.as_bytes());
    }
    client.write_all(&coalesced).await.unwrap();

    let expected_total: usize = payloads.iter().map(|p| p.len()).sum();
    let mut echoed = vec![0u8; expected_total];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payloads.concat().as_bytes());

    drop(client);
    server.close();
    sys.shutdown().await.unwrap();
}

// ── 3. Per-Connection Actor Fault Isolation & RAII `max_connections` Guard ───

#[derive(Clone, Debug)]
struct ConnEv(TcpConnEvent);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.test.s51.per_conn")]
enum PerConnProto {
    Event(ConnEv),
}

struct PerConnEchoActor {
    writer: TcpWriterHandle,
}

impl Actor for PerConnEchoActor {
    type Protocol = PerConnProto;
}

impl PerConnProtoHandler for PerConnEchoActor {
    fn handle_event(&mut self, ctx: &mut Context<Self>, msg: ConnEv) {
        match msg.0 {
            TcpConnEvent::Data { data, .. } => {
                if data.as_ref() == b"BOOM" {
                    panic!("s51 intentional single-connection actor panic");
                }
                let _ = self.writer.try_write(data);
            }
            TcpConnEvent::Closed { .. } => {
                ctx.quit(ExitReason::Normal);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn s51_tcp_server_per_connection_isolation_and_max_connections_raii_permit_return() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sys_for_accept = sys.clone();

    let cfg = TcpServerConfig {
        max_connections: Some(2),
        conn: TcpConnConfig {
            read_policy: ReadPolicy::Exactly(4),
            ..TcpConnConfig::default()
        },
        ..TcpServerConfig::default()
    };

    let server =
        TcpServer::bind_per_connection(&sys, cfg, move |_conn_id, _peer, writer, _read_control| {
            let actor = sys_for_accept.spawn(PerConnEchoActor { writer })?;
            Ok((actor, ConnEv))
        })
        .await
        .unwrap();
    let addr = server.local_addr();

    // Connect 2 clients -> fills `max_connections == 2`.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let mut c2 = TcpStream::connect(addr).await.unwrap();

    c1.write_all(b"ping").await.unwrap();
    let mut r1 = [0u8; 4];
    c1.read_exact(&mut r1).await.unwrap();
    assert_eq!(&r1, b"ping");

    c2.write_all(b"pong").await.unwrap();
    let mut r2 = [0u8; 4];
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"pong");
    assert_eq!(server.active_connections(), 2);

    // 3rd client exceeds `max_connections` -> immediately closed (CAF #2212/#2227 immunity).
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    let mut probe = [0u8; 4];
    let c3_res = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut probe))
        .await
        .expect("excess connection must be closed promptly");
    assert!(matches!(c3_res, Ok(0) | Err(_)));
    assert_eq!(server.active_connections(), 2);

    // Crash c1's per-connection actor with `BOOM` -> c1 disconnects & returns its RAII permit,
    // while c2 remains completely healthy!
    c1.write_all(b"BOOM").await.unwrap();
    let c1_eof = tokio::time::timeout(Duration::from_secs(3), c1.read(&mut probe))
        .await
        .expect("panicked connection actor must close its socket");
    assert!(matches!(c1_eof, Ok(0) | Err(_)));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while server.active_connections() != 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // c2 still echoes cleanly despite c1's panic!
    c2.write_all(b"good").await.unwrap();
    c2.read_exact(&mut r2).await.unwrap();
    assert_eq!(&r2, b"good");

    // 4th client now succeeds immediately because c1's RAII OwnedSemaphorePermit was returned!
    let mut c4 = TcpStream::connect(addr).await.unwrap();
    c4.write_all(b"slot").await.unwrap();
    let mut r4 = [0u8; 4];
    c4.read_exact(&mut r4).await.unwrap();
    assert_eq!(&r4, b"slot");
    assert_eq!(server.active_connections(), 2);

    drop(c2);
    drop(c4);
    sys.shutdown().await.unwrap();

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while server.active_connections() != 0 {
        assert!(tokio::time::Instant::now() < deadline2);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ── 4. mTLS TcpServer + TcpClient & Parallel Slowloris Handshake Isolation ───

#[cfg(feature = "tls")]
#[tokio::test]
async fn s51_tcp_server_and_client_mtls_and_parallel_slow_tls_isolation() {
    use raf::{TlsCaBundle, TlsClientConfig, TlsIdentity, TlsServerConfig};

    let mut ca_params = rcgen::CertificateParams::new(vec!["raf-s51-ca".to_owned()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let cli_params = rcgen::CertificateParams::new(vec!["raf-client".to_owned()]).unwrap();
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let ca_bundle = TlsCaBundle::from_pem(ca_cert.pem().as_bytes()).unwrap();
    let srv_tls = TlsServerConfig::new(
        TlsIdentity::from_pem(
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .unwrap(),
    )
    .with_client_ca(ca_bundle.clone())
    .with_alpn_protocols(vec![]);

    let cli_tls = TlsClientConfig::new(ca_bundle.clone())
        .with_identity(
            TlsIdentity::from_pem(
                cli_cert.pem().as_bytes(),
                cli_key.serialize_pem().as_bytes(),
            )
            .unwrap(),
        )
        .with_alpn_protocols(vec![]);

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sys_accept = sys.clone();
    let srv_cfg = TcpServerConfig {
        max_connections: Some(4),
        conn: TcpConnConfig {
            read_policy: ReadPolicy::Exactly(8),
            ..TcpConnConfig::default()
        },
        tls: Some(srv_tls),
        tls_handshake_timeout: Duration::from_millis(250),
        ..TcpServerConfig::default()
    };

    let server =
        TcpServer::bind_per_connection(&sys, srv_cfg, move |_id, _peer, writer, _read_control| {
            let actor = sys_accept.spawn(PerConnEchoActor { writer })?;
            Ok((actor, ConnEv))
        })
        .await
        .unwrap();
    let port = server.local_addr().port();

    // 1. Open a slowloris raw TCP socket that NEVER sends TLS ClientHello!
    let _slowloris = TcpStream::connect(server.local_addr()).await.unwrap();

    // 2. Simultaneously connect a valid mTLS `TcpClient` -> must NOT be blocked by slowloris!
    let cli_events = Arc::new(std::sync::Mutex::new(Vec::<TcpConnEvent>::new()));
    let cli_notify = Arc::new(Notify::new());

    struct ClientCollector {
        events: Arc<std::sync::Mutex<Vec<TcpConnEvent>>>,
        notify: Arc<Notify>,
    }
    impl Actor for ClientCollector {
        type Protocol = PerConnProto;
    }
    impl PerConnProtoHandler for ClientCollector {
        fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: ConnEv) {
            self.events.lock().unwrap().push(msg.0);
            self.notify.notify_waiters();
        }
    }

    let cli_actor = sys
        .spawn_ready(ClientCollector {
            events: Arc::clone(&cli_events),
            notify: Arc::clone(&cli_notify),
        })
        .await
        .unwrap();

    let cli_cfg = TcpConnConfig {
        read_policy: ReadPolicy::Exactly(8),
        tls: Some(cli_tls),
        ..TcpConnConfig::default()
    };
    let t0 = tokio::time::Instant::now();
    let conn = TcpClient::connect_host(&sys, "localhost", port, cli_cfg, cli_actor, ConnEv)
        .await
        .unwrap();
    // Parallel handshake must complete well before slowloris 250ms timeout!
    assert!(t0.elapsed() < Duration::from_millis(200));

    conn.writer()
        .write_async(Bytes::from_static(b"mtls-ok!"))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if cli_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, TcpConnEvent::Data { data, .. } if data.as_ref() == b"mtls-ok!"))
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        let _ = tokio::time::timeout(Duration::from_millis(30), cli_notify.notified()).await;
    }

    // 3. Unauthenticated TLS client (no client cert) must be rejected cleanly by mTLS!
    let unauth_cli_actor = sys
        .spawn_ready(ClientCollector {
            events: Arc::new(std::sync::Mutex::new(Vec::new())),
            notify: Arc::new(Notify::new()),
        })
        .await
        .unwrap();
    let unauth_cfg = TcpConnConfig {
        tls: Some(TlsClientConfig::new(ca_bundle).with_alpn_protocols(vec![])),
        ..TcpConnConfig::default()
    };
    let unauth_res = TcpClient::connect_host(
        &sys,
        "localhost",
        port,
        unauth_cfg,
        unauth_cli_actor,
        ConnEv,
    )
    .await;
    // In TLS 1.3 the server sends its certificate_required alert right after
    // client Finished, so either handshake fails immediately OR first read sees Closed!
    if let Ok(unauth_conn) = unauth_res {
        let _ = unauth_conn.writer().try_write(Bytes::from_static(b"fail"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(unauth_conn.writer().is_closed());
    }

    // 4. Close valid client & verify slowloris timed out and returned its RAII permit (`active == 0`)!
    conn.close();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while server.active_connections() != 0 {
        assert!(tokio::time::Instant::now() < deadline2);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify `IoCloseReason` is cleanly exported and matched.
    let _ = IoCloseReason::Eof;
    server.close();
    sys.shutdown().await.unwrap();
}

// ── 5. S52 UDP Connectionless Multi-Client Server & Connected Host Client ────

#[derive(Clone, Debug)]
struct UdpEvMsg(UdpEvent);

#[derive(Clone, Debug)]
struct SetUdpHandle(UdpHandle);

#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.test.s52.udp")]
enum UdpTestProto {
    Event(UdpEvMsg),
    SetHandle(SetUdpHandle),
}

struct UdpEchoServerActor {
    handle: Option<UdpHandle>,
    sent_acks: Arc<AtomicUsize>,
    rx_count: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Actor for UdpEchoServerActor {
    type Protocol = UdpTestProto;
}

impl UdpTestProtoHandler for UdpEchoServerActor {
    fn handle_set_handle(&mut self, _ctx: &mut Context<Self>, msg: SetUdpHandle) {
        self.handle = Some(msg.0);
    }

    fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: UdpEvMsg) {
        match msg.0 {
            UdpEvent::Datagram {
                peer_addr, data, ..
            } => {
                self.rx_count.fetch_add(1, Ordering::SeqCst);
                if let Some(ref h) = self.handle {
                    let _ = h.try_send_to(peer_addr, data);
                }
                self.notify.notify_waiters();
            }
            UdpEvent::Sent { .. } => {
                self.sent_acks.fetch_add(1, Ordering::SeqCst);
                self.notify.notify_waiters();
            }
            _ => {}
        }
    }
}

struct UdpCollectorActor {
    events: Arc<std::sync::Mutex<Vec<UdpEvent>>>,
    notify: Arc<Notify>,
    delay: Option<Duration>,
}

impl Actor for UdpCollectorActor {
    type Protocol = UdpTestProto;
}

impl UdpTestProtoHandler for UdpCollectorActor {
    fn handle_set_handle(&mut self, _ctx: &mut Context<Self>, _msg: SetUdpHandle) {}

    fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: UdpEvMsg) {
        if let Some(d) = self.delay {
            std::thread::sleep(d);
        }
        self.events.lock().unwrap().push(msg.0);
        self.notify.notify_waiters();
    }
}

#[tokio::test]
async fn s52_udp_connectionless_multi_client_and_connected_client_host() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let sent_acks = Arc::new(AtomicUsize::new(0));
    let rx_count = Arc::new(AtomicUsize::new(0));
    let srv_notify = Arc::new(Notify::new());

    let srv_actor = sys
        .spawn_ready(UdpEchoServerActor {
            handle: None,
            sent_acks: Arc::clone(&sent_acks),
            rx_count: Arc::clone(&rx_count),
            notify: Arc::clone(&srv_notify),
        })
        .await
        .unwrap();

    let srv_cfg = UdpConfig {
        max_datagram_size: 4096,
        read_pool_capacity: 64 * 1024,
        ack_writes: true,
        start_halted: true,
        ..UdpConfig::default()
    };
    let srv_handle = UdpEndpoint::bind(
        &sys,
        "127.0.0.1:0".parse().unwrap(),
        srv_cfg,
        srv_actor.clone(),
        UdpEvMsg,
    )
    .await
    .unwrap();

    // Connectionless socket must reject `try_send` with `NoRouteToReceivingNode`.
    assert_eq!(
        srv_handle.try_send(Bytes::from_static(b"nope")),
        Err(SendError::NoRouteToReceivingNode)
    );
    srv_handle.set_broadcast(true).unwrap();
    srv_handle.set_ttl(64).unwrap();

    // Deliver handle to echo actor, then unhalt!
    raf::anon_mail(SetUdpHandle(srv_handle.clone()))
        .send(&srv_actor)
        .unwrap();
    // Ensure SetHandle processes before opening traffic.
    tokio::time::sleep(Duration::from_millis(10)).await;
    srv_handle.read_control().trigger();

    let srv_addr = srv_handle.local_addr();

    // 1. Connected UDP client via `connect_host("localhost", port)` using `send_async` & `try_send`.
    let cli_events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cli_notify = Arc::new(Notify::new());
    let cli_actor = sys
        .spawn_ready(UdpCollectorActor {
            events: Arc::clone(&cli_events),
            notify: Arc::clone(&cli_notify),
            delay: None,
        })
        .await
        .unwrap();
    let cli_cfg = UdpConfig {
        max_datagram_size: 2048,
        ack_writes: true,
        ..UdpConfig::default()
    };
    let cli_handle = UdpEndpoint::connect_host(
        &sys,
        "127.0.0.1:0".parse().unwrap(),
        "localhost",
        srv_addr.port(),
        cli_cfg,
        cli_actor,
        UdpEvMsg,
    )
    .await
    .unwrap();

    cli_handle
        .send_async(Bytes::from_static(b"udp-hello-1"))
        .await
        .unwrap();
    cli_handle
        .try_send(Bytes::from_static(b"udp-hello-2"))
        .unwrap();

    // 2. Also drive 6 concurrent raw Tokio UDP clients against the same server.
    let mut raw_tasks = Vec::new();
    for idx in 0..6usize {
        raw_tasks.push(tokio::spawn(async move {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let payload = format!("raw-client-{idx}");
            sock.send_to(payload.as_bytes(), srv_addr).await.unwrap();
            let mut buf = [0u8; 64];
            let (n, from) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                .await
                .expect("raw UDP echo reply")
                .unwrap();
            assert_eq!(from, srv_addr);
            assert_eq!(&buf[..n], payload.as_bytes());
        }));
    }
    for t in raw_tasks {
        t.await.unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let echoed: Vec<Bytes> = cli_events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                UdpEvent::Datagram { data, .. } => Some(data.clone()),
                _ => None,
            })
            .collect();
        if echoed.len() == 2 {
            assert!(echoed.contains(&Bytes::from_static(b"udp-hello-1")));
            assert!(echoed.contains(&Bytes::from_static(b"udp-hello-2")));
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        let _ = tokio::time::timeout(Duration::from_millis(30), cli_notify.notified()).await;
    }

    assert!(sent_acks.load(Ordering::SeqCst) >= 8);
    cli_handle.close();
    srv_handle.close();
    assert!(cli_handle.is_closed());
    assert!(srv_handle.is_closed());
    sys.shutdown().await.unwrap();
}

#[tokio::test]
async fn s52_udp_read_control_backpressure_and_passivated() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let notify = Arc::new(Notify::new());
    let actor = sys
        .spawner()
        .mailbox_capacity(2)
        .spawn_ready(UdpCollectorActor {
            events: Arc::clone(&events),
            notify: Arc::clone(&notify),
            delay: None,
        })
        .await
        .unwrap();

    let cfg = UdpConfig {
        max_datagram_size: 1024,
        start_halted: true,
        ..UdpConfig::default()
    };
    let udp = UdpEndpoint::bind(&sys, "127.0.0.1:0".parse().unwrap(), cfg, actor, UdpEvMsg)
        .await
        .unwrap();
    assert!(udp.read_control().is_halted());

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..4u8 {
        sender.send_to(&[i; 8], udp.local_addr()).await.unwrap();
    }

    // Halted -> zero datagrams delivered yet.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(events.lock().unwrap().is_empty());

    // Grant budget of 2 -> strictly 2 datagrams + Passivated!
    udp.read_control().trigger_n(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, UdpEvent::Passivated { .. }))
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        let _ = tokio::time::timeout(Duration::from_millis(30), notify.notified()).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(udp.read_control().is_halted());
    let dgram_count = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, UdpEvent::Datagram { .. }))
        .count();
    assert_eq!(dgram_count, 2);

    // Resume -> drains remaining 2 datagrams cleanly.
    udp.read_control().trigger();
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let count = events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, UdpEvent::Datagram { .. }))
            .count();
        if count == 4 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline2);
        let _ = tokio::time::timeout(Duration::from_millis(30), notify.notified()).await;
    }

    sys.shutdown().await.unwrap();
    assert!(udp.is_closed());
}

#[tokio::test]
async fn s52_udp_loopback_multicast_and_unix_reuse_port() {
    use std::net::Ipv4Addr;

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

    // 1. Verify IPv4 loopback multicast join/leave lifecycle (delivering if host routes multicast).
    let mc_events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mc_notify = Arc::new(Notify::new());
    let mc_actor = sys
        .spawn_ready(UdpCollectorActor {
            events: Arc::clone(&mc_events),
            notify: Arc::clone(&mc_notify),
            delay: None,
        })
        .await
        .unwrap();
    let mc_handle = UdpEndpoint::bind(
        &sys,
        "0.0.0.0:0".parse().unwrap(),
        UdpConfig::default(),
        mc_actor,
        UdpEvMsg,
    )
    .await
    .unwrap();
    let mcast_group = Ipv4Addr::new(239, 255, 42, 99);
    if mc_handle
        .join_multicast_v4(mcast_group, Ipv4Addr::LOCALHOST)
        .is_ok()
    {
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = tx.set_multicast_loop_v4(true);
        let _ = tx
            .send_to(b"mcast-ping", (mcast_group, mc_handle.local_addr().port()))
            .await;
        let _ = tokio::time::timeout(Duration::from_millis(150), mc_notify.notified()).await;
        mc_handle
            .leave_multicast_v4(mcast_group, Ipv4Addr::LOCALHOST)
            .unwrap();
    }
    mc_handle.close();

    // 2. Unix `SO_REUSEPORT`: bind two independent actors to the EXACT same UDP port!
    #[cfg(unix)]
    {
        let ev1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let n1 = Arc::new(Notify::new());
        let a1 = sys
            .spawn_ready(UdpCollectorActor {
                events: Arc::clone(&ev1),
                notify: Arc::clone(&n1),
                delay: None,
            })
            .await
            .unwrap();

        let ev2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let n2 = Arc::new(Notify::new());
        let a2 = sys
            .spawn_ready(UdpCollectorActor {
                events: Arc::clone(&ev2),
                notify: Arc::clone(&n2),
                delay: None,
            })
            .await
            .unwrap();

        let cfg = UdpConfig {
            reuse_address: true,
            reuse_port: true,
            ..UdpConfig::default()
        };
        let h1 = UdpEndpoint::bind(
            &sys,
            "127.0.0.1:0".parse().unwrap(),
            cfg.clone(),
            a1,
            UdpEvMsg,
        )
        .await
        .unwrap();
        let shared_addr = h1.local_addr();
        let h2 = UdpEndpoint::bind(&sys, shared_addr, cfg, a2, UdpEvMsg)
            .await
            .unwrap();
        assert_eq!(h1.local_addr(), h2.local_addr());

        // Send 20 packets from 20 distinct ephemeral source ports so kernel
        // SO_REUSEPORT hashing distributes traffic across both bound sockets.
        for i in 0..20u8 {
            let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            tx.send_to(&[i; 4], shared_addr).await.unwrap();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let c1 = ev1
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, UdpEvent::Datagram { .. }))
                .count();
            let c2 = ev2
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, UdpEvent::Datagram { .. }))
                .count();
            if c1 + c2 == 20 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        h1.close();
        h2.close();
    }

    sys.shutdown().await.unwrap();
}

// ── IO Audit Regression Tests (IO-B2, IO-B3, IO-B5, IO-B6, IO-B7, IO-P6) ────

struct UdpReplyAndQuitActor {
    handle: Arc<std::sync::Mutex<Option<UdpHandle>>>,
}

impl Actor for UdpReplyAndQuitActor {
    type Protocol = UdpTestProto;
}

impl UdpTestProtoHandler for UdpReplyAndQuitActor {
    fn handle_set_handle(&mut self, _ctx: &mut Context<Self>, msg: SetUdpHandle) {
        *self.handle.lock().unwrap() = Some(msg.0);
    }

    fn handle_event(&mut self, ctx: &mut Context<Self>, msg: UdpEvMsg) {
        if let UdpEvent::Datagram { peer_addr, .. } = msg.0 {
            if let Some(h) = self.handle.lock().unwrap().as_ref() {
                let _ = h.try_send_to(peer_addr, Bytes::from_static(b"final-udp-reply"));
            }
            ctx.quit(ExitReason::Normal);
        }
    }
}

#[tokio::test]
async fn io_b2_udp_graceful_actor_exit_drains_final_queued_datagram() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let handle_slot: Arc<std::sync::Mutex<Option<UdpHandle>>> =
        Arc::new(std::sync::Mutex::new(None));
    let actor = sys
        .spawn_ready(UdpReplyAndQuitActor {
            handle: Arc::clone(&handle_slot),
        })
        .await
        .unwrap();

    let udp = UdpEndpoint::bind(
        &sys,
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig::default(),
        actor,
        UdpEvMsg,
    )
    .await
    .unwrap();
    let srv_addr = udp.local_addr();
    *handle_slot.lock().unwrap() = Some(udp.clone());

    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(b"trigger-quit", srv_addr).await.unwrap();

    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
        .await
        .expect("IO-B2: final UDP reply queued right before ctx.quit(Normal) must not be dropped")
        .unwrap();
    assert_eq!(&buf[..n], b"final-udp-reply");

    // Once drained, the UDP endpoint must transition cleanly to closed.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !udp.is_closed() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    sys.shutdown().await.unwrap();
}

#[cfg(feature = "tls")]
#[derive(Clone, Debug)]
struct QuitGracefully;

#[cfg(feature = "tls")]
#[derive(Protocol, Clone, Debug)]
#[protocol(name = "raf.test.io_audit.quit_broker")]
enum QuitBrokerProto {
    Event(BrokerEv),
    Quit(QuitGracefully),
}

#[cfg(feature = "tls")]
struct GracefulQuitBroker;

#[cfg(feature = "tls")]
impl Actor for GracefulQuitBroker {
    type Protocol = QuitBrokerProto;
}

#[cfg(feature = "tls")]
impl QuitBrokerProtoHandler for GracefulQuitBroker {
    fn handle_event(&mut self, _ctx: &mut Context<Self>, _msg: BrokerEv) {}

    fn handle_quit(&mut self, ctx: &mut Context<Self>, _msg: QuitGracefully) {
        ctx.quit(ExitReason::Normal);
    }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn io_b5_tcp_broker_graceful_exit_aborts_stalled_tls_handshake_immediately() {
    use raf::{TlsIdentity, TlsServerConfig};

    let mut ca_params = rcgen::CertificateParams::new(vec!["raf-iob5-ca".to_owned()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let srv_tls = TlsServerConfig::new(
        TlsIdentity::from_pem(
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .unwrap(),
    )
    .with_alpn_protocols(vec![]);

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let broker = sys.spawn_ready(GracefulQuitBroker).await.unwrap();

    let srv_cfg = TcpServerConfig {
        tls: Some(srv_tls),
        // Intentionally huge handshake timeout: graceful broker exit MUST abort
        // the stalled TLS handshake immediately without waiting 10 seconds!
        tls_handshake_timeout: Duration::from_secs(10),
        ..TcpServerConfig::default()
    };
    let server = TcpServer::bind_broker(&sys, srv_cfg, broker.clone(), BrokerEv)
        .await
        .unwrap();

    // Open a raw TCP connection and deliberately send NO ClientHello so the
    // server sits inside `finish_accepted_stream`.
    let _stalled_peer = TcpStream::connect(server.local_addr()).await.unwrap();
    let accept_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while server.active_connections() == 0 {
        assert!(tokio::time::Instant::now() < accept_deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Gracefully stop the broker (`ExitReason::Normal`) — NOT `server.close()`.
    anon_mail(QuitGracefully).send(&broker).unwrap();

    let start = tokio::time::Instant::now();
    let retire_deadline = start + Duration::from_secs(2);
    while server.active_connections() != 0 {
        assert!(
            tokio::time::Instant::now() < retire_deadline,
            "IO-B5: stalled TLS handshake must be aborted immediately on graceful broker exit"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "IO-B5: handshake teardown took {:?}, expected well under 10s tls_handshake_timeout",
        start.elapsed()
    );

    sys.shutdown().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn io_b3_tls_explicit_flush_completes_and_respects_graceful_retire() {
    use raf::{TlsCaBundle, TlsClientConfig, TlsIdentity, TlsServerConfig};

    let mut ca_params = rcgen::CertificateParams::new(vec!["raf-iob3-ca".to_owned()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let ca_bundle = TlsCaBundle::from_pem(ca_cert.pem().as_bytes()).unwrap();
    let srv_tls = TlsServerConfig::new(
        TlsIdentity::from_pem(
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .unwrap(),
    )
    .with_alpn_protocols(vec![]);

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    let broker = sys.spawn_ready(GracefulQuitBroker).await.unwrap();
    let srv = TcpServer::bind_broker(
        &sys,
        TcpServerConfig {
            tls: Some(srv_tls),
            ..TcpServerConfig::default()
        },
        broker.clone(),
        BrokerEv,
    )
    .await
    .unwrap();

    let ack_count = Arc::new(AtomicUsize::new(0));
    let ack_notify = Arc::new(Notify::new());
    struct FlushCollector {
        ack_count: Arc<AtomicUsize>,
        ack_notify: Arc<Notify>,
    }
    impl Actor for FlushCollector {
        type Protocol = PerConnProto;
    }
    impl PerConnProtoHandler for FlushCollector {
        fn handle_event(&mut self, _ctx: &mut Context<Self>, msg: ConnEv) {
            if matches!(msg.0, TcpConnEvent::WriteAck { .. }) {
                self.ack_count.fetch_add(1, Ordering::AcqRel);
                self.ack_notify.notify_waiters();
            }
        }
    }

    let cli_actor = sys
        .spawn_ready(FlushCollector {
            ack_count: Arc::clone(&ack_count),
            ack_notify: Arc::clone(&ack_notify),
        })
        .await
        .unwrap();
    let cli_tls = TlsClientConfig::new(ca_bundle)
        .with_server_name("localhost")
        .with_alpn_protocols(vec![]);
    let conn = TcpClient::connect(
        &sys,
        srv.local_addr(),
        TcpConnConfig {
            ack_writes: true,
            tls: Some(cli_tls),
            ..TcpConnConfig::default()
        },
        cli_actor,
        ConnEv,
    )
    .await
    .unwrap();

    // Trigger explicit empty-batch TLS flush (`else if explicit_flush` path).
    conn.writer().flush().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ack_count.load(Ordering::Acquire) == 0 {
        assert!(tokio::time::Instant::now() < deadline);
        let _ = tokio::time::timeout(Duration::from_millis(50), ack_notify.notified()).await;
    }

    // Graceful broker exit + client shutdown_write must unwind promptly.
    anon_mail(QuitGracefully).send(&broker).unwrap();
    conn.writer().shutdown_write();
    let close_dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while srv.active_connections() != 0 {
        assert!(tokio::time::Instant::now() < close_dl);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sys.shutdown().await.unwrap();
}

#[tokio::test]
async fn io_b6_tcp_shutdown_write_interrupted_by_system_shutdown_marks_closed() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _accept_task = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        // Hold peer socket open so read half does not observe EOF before system shutdown.
        std::future::pending::<()>().await;
    });

    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();
    struct NoopConnActor;
    impl Actor for NoopConnActor {
        type Protocol = PerConnProto;
    }
    impl PerConnProtoHandler for NoopConnActor {
        fn handle_event(&mut self, _ctx: &mut Context<Self>, _msg: ConnEv) {}
    }
    let actor = sys.spawn_ready(NoopConnActor).await.unwrap();
    let conn = TcpClient::connect(&sys, addr, TcpConnConfig::default(), actor, ConnEv)
        .await
        .unwrap();

    conn.writer()
        .try_write(Bytes::from_static(b"half-close-payload"))
        .unwrap();
    conn.writer().shutdown_write();
    sys.shutdown().await.unwrap();

    assert!(
        conn.writer().is_closed(),
        "IO-B6: writer handle must report is_closed() == true after SystemShutdown interrupts shutdown_write()"
    );
}

#[tokio::test]
async fn io_b7_and_io_p6_ack_writes_bidirectional_and_udp_ip_literal_connect() {
    let sys = ActorSystem::new(ActorSystemConfig::default()).unwrap();

    let srv_events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let srv_notify = Arc::new(Notify::new());
    let srv_actor = sys
        .spawn_ready(UdpCollectorActor {
            events: Arc::clone(&srv_events),
            notify: Arc::clone(&srv_notify),
            delay: None,
        })
        .await
        .unwrap();
    let srv = UdpEndpoint::bind(
        &sys,
        "127.0.0.1:0".parse().unwrap(),
        UdpConfig {
            ack_writes: true,
            ..UdpConfig::default()
        },
        srv_actor,
        UdpEvMsg,
    )
    .await
    .unwrap();

    let cli_events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cli_notify = Arc::new(Notify::new());
    let cli_actor = sys
        .spawn_ready(UdpCollectorActor {
            events: Arc::clone(&cli_events),
            notify: Arc::clone(&cli_notify),
            delay: None,
        })
        .await
        .unwrap();
    // Exercises `IO-P6b` IP-literal fast path on `UdpEndpoint::connect_host` + `ack_writes`.
    let cli = UdpEndpoint::connect_host(
        &sys,
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1",
        srv.local_addr().port(),
        UdpConfig {
            ack_writes: true,
            ..UdpConfig::default()
        },
        cli_actor,
        UdpEvMsg,
    )
    .await
    .unwrap();

    // Burst outbound sends with `ack_writes = true` while simultaneously sending
    // inbound datagrams to confirm bounded ack batches do not starve reads (`IO-B7`).
    for i in 0..128u8 {
        cli.send_async(Bytes::from(vec![i; 16])).await.unwrap();
    }
    srv.send_to_async(cli.local_addr(), Bytes::from_static(b"inbound-probe"))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let got_probe = cli_events.lock().unwrap().iter().any(
            |ev| matches!(ev, UdpEvent::Datagram { data, .. } if data.as_ref() == b"inbound-probe"),
        );
        let got_acks = cli_events
            .lock()
            .unwrap()
            .iter()
            .filter(|ev| matches!(ev, UdpEvent::Sent { .. }))
            .count();
        if got_probe && got_acks == 128 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        let _ = tokio::time::timeout(Duration::from_millis(20), cli_notify.notified()).await;
    }

    cli.close();
    srv.close();
    sys.shutdown().await.unwrap();
}
