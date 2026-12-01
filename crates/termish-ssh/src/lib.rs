pub mod bastion;
pub mod client;
pub mod error;
pub mod known_hosts;
pub mod proxy_command;
pub mod sftp;
pub mod tunnel;

pub use bastion::{BastionPool, BastionPoolKey};
pub use client::{
    HostKeyCallback, HostKeyDecision, HostKeyPrompt, SessionState, SshAuth, SshConnectRequest,
    SshEvent, SshHopConfig, SshManager, SshSession,
};
pub use error::{Result, SshError};
pub use known_hosts::{HostKeyInfo, KnownHostsStatus, KnownHostsStore};
pub use proxy_command::{ProxyCommandStream, expand_proxy_command};
pub use sftp::{SftpClient, SftpEntry, SftpTransferProgress};
pub use tunnel::{ActiveTunnelInfo, RunningTunnel, Socks5Target, parse_socks5_address};

#[cfg(test)]
mod integration_tests {
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use russh::keys::{Algorithm, PrivateKey, ssh_key};
    use russh::server::{self, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
    use russh::{Channel, ChannelId, Pty};
    use secrecy::SecretString;
    use tempfile::tempdir;
    use tokio::io::copy_bidirectional;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::*;

    /// Lightweight in-process SSH server supporting password/publickey auth,
    /// interactive echo shell, and RFC 4254 `direct-tcpip` bastion forwarding.
    #[derive(Clone)]
    struct TestSshServer {
        expected_user: String,
        expected_password: Option<String>,
        allowed_pubkey_fp: Option<String>,
        banner: String,
        allow_direct_tcpip: bool,
        connections_accepted: Arc<AtomicUsize>,
        shell_channels: HashSet<ChannelId>,
    }

    impl server::Server for TestSshServer {
        type Handler = Self;

        fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
            self.connections_accepted.fetch_add(1, Ordering::SeqCst);
            let mut cloned = self.clone();
            cloned.shell_channels.clear();
            cloned
        }
    }

    impl server::Handler for TestSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> std::result::Result<server::Auth, Self::Error> {
            if user == self.expected_user && self.expected_password.as_deref() == Some(password) {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> std::result::Result<server::Auth, Self::Error> {
            let fp = key
                .public_key
                .fingerprint(russh::keys::HashAlg::Sha256)
                .to_string();
            if user == self.expected_user && self.allowed_pubkey_fp.as_deref() == Some(fp.as_str())
            {
                Ok(server::Auth::Accept)
            } else {
                Ok(server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(Pty, u32)],
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            self.shell_channels.insert(channel);
            session.channel_success(channel)?;
            session.data(channel, self.banner.as_bytes().to_vec())?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            if !self.shell_channels.contains(&channel) {
                return Ok(());
            }
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(data);
            session.data(channel, reply)?;
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> std::result::Result<(), Self::Error> {
            if !self.allow_direct_tcpip {
                return Ok(());
            }

            let target_addr = format!("{host_to_connect}:{port_to_connect}");
            let mut upstream = TcpStream::connect(target_addr).await?;
            reply.accept().await;

            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let _ = copy_bidirectional(&mut stream, &mut upstream).await;
            });
            Ok(())
        }
    }

    async fn spawn_test_server(mut server: TestSshServer) -> SocketAddr {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let config = Arc::new(server::Config {
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            ..Default::default()
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let _ = server.run_on_socket(config, &listener).await;
        });
        addr
    }

    fn always_decision(decision: HostKeyDecision) -> HostKeyCallback {
        Arc::new(move |_prompt| Box::pin(async move { decision }))
    }

    async fn wait_for_output(rx: &mut mpsc::Receiver<SshEvent>, needle: &str) -> String {
        let mut buf = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Some(SshEvent::Output(bytes))) => {
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                    if buf.contains(needle) {
                        return buf;
                    }
                }
                Ok(Some(SshEvent::Closed { .. })) | Ok(None) => break,
                _ => {}
            }
        }
        buf
    }

    #[tokio::test]
    async fn direct_ssh_password_tofu_save_and_reconnect_without_prompt() {
        let dir = tempdir().unwrap();
        let kh_path = dir.path().join("known_hosts");

        let addr = spawn_test_server(TestSshServer {
            expected_user: "alice".into(),
            expected_password: Some("s3cr3t".into()),
            allowed_pubkey_fp: None,
            banner: "WELCOME_DIRECT\n".into(),
            allow_direct_tcpip: false,
            connections_accepted: Arc::new(AtomicUsize::new(0)),
            shell_channels: HashSet::new(),
        })
        .await;

        let manager = SshManager::new();
        let mut req = SshConnectRequest::direct(SshHopConfig {
            host_id: None,
            hostname: "127.0.0.1".into(),
            port: addr.port(),
            username: "alice".into(),
            auth: SshAuth::Password(SecretString::from("s3cr3t")),
            keepalive_interval_secs: 0,
            proxy_command: None,
        });
        req.known_hosts_path = Some(kh_path.clone());

        // First connect triggers TOFU prompt -> TrustAndSave
        let prompt_count = Arc::new(AtomicUsize::new(0));
        let pc = prompt_count.clone();
        let cb: HostKeyCallback = Arc::new(move |prompt| {
            pc.fetch_add(1, Ordering::SeqCst);
            assert!(!prompt.is_key_changed);
            Box::pin(async { HostKeyDecision::TrustAndSave })
        });

        let (session, mut rx) = manager.connect_interactive(req.clone(), cb).await.unwrap();
        let out = wait_for_output(&mut rx, "WELCOME_DIRECT").await;
        assert!(out.contains("WELCOME_DIRECT"));

        session.resize(140, 40).await.unwrap();
        session.write(b"hello_ssh".to_vec()).await.unwrap();
        let echoed = wait_for_output(&mut rx, "echo:hello_ssh").await;
        assert!(echoed.contains("echo:hello_ssh"));
        session.close().await;
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);

        // Second connect must trust from saved known_hosts WITHOUT invoking callback
        let pc2 = prompt_count.clone();
        let cb2: HostKeyCallback = Arc::new(move |_| {
            pc2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { HostKeyDecision::Reject })
        });
        let (session2, mut rx2) = manager.connect_interactive(req, cb2).await.unwrap();
        let out2 = wait_for_output(&mut rx2, "WELCOME_DIRECT").await;
        assert!(out2.contains("WELCOME_DIRECT"));
        session2.close().await;
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn direct_ssh_rejects_untrusted_host_key() {
        let dir = tempdir().unwrap();
        let addr = spawn_test_server(TestSshServer {
            expected_user: "alice".into(),
            expected_password: Some("s3cr3t".into()),
            allowed_pubkey_fp: None,
            banner: "NOPE\n".into(),
            allow_direct_tcpip: false,
            connections_accepted: Arc::new(AtomicUsize::new(0)),
            shell_channels: HashSet::new(),
        })
        .await;

        let manager = SshManager::new();
        let mut req = SshConnectRequest::direct(SshHopConfig {
            host_id: None,
            hostname: "127.0.0.1".into(),
            port: addr.port(),
            username: "alice".into(),
            auth: SshAuth::Password(SecretString::from("s3cr3t")),
            keepalive_interval_secs: 0,
            proxy_command: None,
        });
        req.known_hosts_path = Some(dir.path().join("known_hosts"));

        let err = manager
            .connect_interactive(req, always_decision(HostKeyDecision::Reject))
            .await
            .err()
            .expect("expected host key rejection");
        assert!(matches!(err, SshError::HostKeyRejected { .. }));
    }

    #[tokio::test]
    async fn bastion_proxy_jump_with_independent_auth_and_connection_pooling() {
        let dir = tempdir().unwrap();
        let kh_path = dir.path().join("known_hosts");

        // Generate an Ed25519 keypair for the target server (bastion uses password, target uses key)
        let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let client_fp = client_key
            .public_key()
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();
        let client_pem = client_key
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();

        let bastion_conns = Arc::new(AtomicUsize::new(0));
        let bastion_addr = spawn_test_server(TestSshServer {
            expected_user: "jumpuser".into(),
            expected_password: Some("jump-pass".into()),
            allowed_pubkey_fp: None,
            banner: "BASTION\n".into(),
            allow_direct_tcpip: true,
            connections_accepted: bastion_conns.clone(),
            shell_channels: HashSet::new(),
        })
        .await;

        let target_addr = spawn_test_server(TestSshServer {
            expected_user: "dbadmin".into(),
            expected_password: None,
            allowed_pubkey_fp: Some(client_fp),
            banner: "PRIVATE_TARGET_READY\n".into(),
            allow_direct_tcpip: false,
            connections_accepted: Arc::new(AtomicUsize::new(0)),
            shell_channels: HashSet::new(),
        })
        .await;

        let bastion_id = Uuid::new_v4();
        let make_req = || SshConnectRequest {
            session_id: Uuid::new_v4(),
            target: SshHopConfig {
                host_id: None,
                hostname: "127.0.0.1".into(),
                port: target_addr.port(),
                username: "dbadmin".into(),
                auth: SshAuth::PrivateKeyPem {
                    pem: SecretString::from(client_pem.clone()),
                    passphrase: None,
                },
                keepalive_interval_secs: 0,
                proxy_command: None,
            },
            jump_hops: vec![SshHopConfig {
                host_id: Some(bastion_id),
                hostname: "127.0.0.1".into(),
                port: bastion_addr.port(),
                username: "jumpuser".into(),
                auth: SshAuth::Password(SecretString::from("jump-pass")),
                keepalive_interval_secs: 0,
                proxy_command: None,
            }],
            cols: 120,
            rows: 36,
            term: "xterm-256color".into(),
            known_hosts_path: Some(kh_path.clone()),
        };

        let manager = SshManager::new();
        let trust = always_decision(HostKeyDecision::TrustOnce);

        // Open TWO concurrent target sessions through the same bastion
        let (s1, mut rx1) = manager
            .connect_interactive(make_req(), trust.clone())
            .await
            .expect("first bastion-proxied session");
        let (s2, mut rx2) = manager
            .connect_interactive(make_req(), trust)
            .await
            .expect("second bastion-proxied session");

        // Bastion server must have accepted ONLY ONE SSH connection thanks to BastionPool!
        assert_eq!(bastion_conns.load(Ordering::SeqCst), 1);
        assert_eq!(manager.active_bastion_count(), 1);

        assert!(
            wait_for_output(&mut rx1, "PRIVATE_TARGET_READY")
                .await
                .contains("PRIVATE_TARGET_READY")
        );
        assert!(
            wait_for_output(&mut rx2, "PRIVATE_TARGET_READY")
                .await
                .contains("PRIVATE_TARGET_READY")
        );

        s1.write(b"ping1".to_vec()).await.unwrap();
        assert!(
            wait_for_output(&mut rx1, "echo:ping1")
                .await
                .contains("echo:ping1")
        );

        // Close first target -> bastion remains pooled for s2
        s1.close().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(manager.active_bastion_count(), 1);

        // s2 still works over the shared bastion
        s2.write(b"ping2".to_vec()).await.unwrap();
        assert!(
            wait_for_output(&mut rx2, "echo:ping2")
                .await
                .contains("echo:ping2")
        );

        // Close second target -> bastion is evicted cleanly
        s2.close().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while manager.active_bastion_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(manager.active_bastion_count(), 0);
    }

    #[tokio::test]
    async fn local_and_socks5_port_forwarding_over_active_ssh_session() {
        use termish_core::TunnelKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Spawn a tiny TCP echo service simulating an internal database/service behind the SSH server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let mut reply = b"svc:".to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = sock.write_all(&reply).await;
                    }
                });
            }
        });

        let ssh_addr = spawn_test_server(TestSshServer {
            expected_user: "ops".into(),
            expected_password: Some("pw".into()),
            allowed_pubkey_fp: None,
            banner: "READY\n".into(),
            allow_direct_tcpip: true,
            connections_accepted: Arc::new(AtomicUsize::new(0)),
            shell_channels: HashSet::new(),
        })
        .await;

        let dir = tempdir().unwrap();
        let mut req = SshConnectRequest::direct(SshHopConfig {
            host_id: None,
            hostname: "127.0.0.1".into(),
            port: ssh_addr.port(),
            username: "ops".into(),
            auth: SshAuth::Password(SecretString::from("pw")),
            keepalive_interval_secs: 0,
            proxy_command: None,
        });
        req.known_hosts_path = Some(dir.path().join("known_hosts"));

        let manager = SshManager::new();
        let (session, _rx) = manager
            .connect_interactive(req, always_decision(HostKeyDecision::TrustOnce))
            .await
            .unwrap();

        // 1. Test Local Port Forwarding (-L)
        let local_tunnel = session
            .start_tunnel(TunnelKind::Local {
                bind_address: "127.0.0.1".into(),
                bind_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: echo_addr.port(),
            })
            .await
            .unwrap();

        let mut client = TcpStream::connect(&local_tunnel.info.bound_addr)
            .await
            .unwrap();
        client.write_all(b"hello-L").await.unwrap();
        let mut resp = [0u8; 11];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"svc:hello-L");
        local_tunnel.stop();

        // 2. Test Dynamic SOCKS5 Forwarding (-D)
        let socks_tunnel = session
            .start_tunnel(TunnelKind::DynamicSocks5 {
                bind_address: "127.0.0.1".into(),
                bind_port: 0,
            })
            .await
            .unwrap();

        let mut socks = TcpStream::connect(&socks_tunnel.info.bound_addr)
            .await
            .unwrap();
        // Greeting: SOCKS5, 1 method, no-auth
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting_reply = [0u8; 2];
        socks.read_exact(&mut greeting_reply).await.unwrap();
        assert_eq!(greeting_reply, [0x05, 0x00]);

        // CONNECT 127.0.0.1:echo_addr.port()
        let port_be = echo_addr.port().to_be_bytes();
        socks
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
            .await
            .unwrap();
        let mut connect_reply = [0u8; 10];
        socks.read_exact(&mut connect_reply).await.unwrap();
        assert_eq!(connect_reply[1], 0x00);

        socks.write_all(b"hello-D").await.unwrap();
        let mut s_resp = [0u8; 11];
        socks.read_exact(&mut s_resp).await.unwrap();
        assert_eq!(&s_resp, b"svc:hello-D");

        socks_tunnel.stop();
        session.close().await;
    }
}
