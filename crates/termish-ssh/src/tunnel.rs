use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use russh::client;
use serde::{Deserialize, Serialize};
use termish_core::TunnelKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::debug;
use uuid::Uuid;

use crate::client::TermishClientHandler;
use crate::error::{Result, SshError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTunnelInfo {
    pub id: Uuid,
    pub spec: TunnelKind,
    pub bound_addr: String,
}

/// Live handle to a running Local (`-L`), Remote (`-R`), or Dynamic SOCKS5 (`-D`) tunnel.
pub struct RunningTunnel {
    pub info: ActiveTunnelInfo,
    shutdown_tx: watch::Sender<bool>,
}

impl RunningTunnel {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for RunningTunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts a Local Port Forwarding (`-L bind_address:bind_port -> target_host:target_port`) listener.
pub async fn start_local_forward(
    handle: Arc<client::Handle<TermishClientHandler>>,
    bind_address: String,
    bind_port: u16,
    target_host: String,
    target_port: u16,
) -> Result<RunningTunnel> {
    let listener = TcpListener::bind((bind_address.as_str(), bind_port))
        .await
        .map_err(|e| {
            SshError::Transport(format!(
                "failed binding local forward {bind_address}:{bind_port}: {e}"
            ))
        })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| SshError::Transport(e.to_string()))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let target_host_clone = target_host.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut inbound, peer)) = accepted else {
                        break;
                    };
                    let handle = handle.clone();
                    let dst_host = target_host_clone.clone();
                    tokio::spawn(async move {
                        match handle
                            .channel_open_direct_tcpip(
                                dst_host,
                                u32::from(target_port),
                                peer.ip().to_string(),
                                u32::from(peer.port()),
                            )
                            .await
                        {
                            Ok(channel) => {
                                let mut ssh_stream = channel.into_stream();
                                let _ = copy_bidirectional(&mut inbound, &mut ssh_stream).await;
                            }
                            Err(err) => {
                                debug!(error = %err, "local forward direct-tcpip failed");
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(RunningTunnel {
        info: ActiveTunnelInfo {
            id: Uuid::new_v4(),
            spec: TunnelKind::Local {
                bind_address,
                bind_port: local_addr.port(),
                target_host,
                target_port,
            },
            bound_addr: local_addr.to_string(),
        },
        shutdown_tx,
    })
}

/// Starts a Dynamic SOCKS5 (`-D bind_address:bind_port`) proxy forwarding traffic over `direct-tcpip`.
pub async fn start_socks5_forward(
    handle: Arc<client::Handle<TermishClientHandler>>,
    bind_address: String,
    bind_port: u16,
) -> Result<RunningTunnel> {
    let listener = TcpListener::bind((bind_address.as_str(), bind_port))
        .await
        .map_err(|e| {
            SshError::Transport(format!(
                "failed binding SOCKS5 proxy {bind_address}:{bind_port}: {e}"
            ))
        })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| SshError::Transport(e.to_string()))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        break;
                    };
                    let handle = handle.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_socks5_client(stream, peer, handle).await {
                            debug!(error = %err, "SOCKS5 client failed");
                        }
                    });
                }
            }
        }
    });

    Ok(RunningTunnel {
        info: ActiveTunnelInfo {
            id: Uuid::new_v4(),
            spec: TunnelKind::DynamicSocks5 {
                bind_address,
                bind_port: local_addr.port(),
            },
            bound_addr: local_addr.to_string(),
        },
        shutdown_tx,
    })
}

/// Requests a Remote Port Forwarding (`-R bind_address:bind_port -> target_host:target_port`)
/// on the remote SSH server.
pub async fn start_remote_forward(
    handle: Arc<client::Handle<TermishClientHandler>>,
    bind_address: String,
    bind_port: u16,
    target_host: String,
    target_port: u16,
) -> Result<RunningTunnel> {
    let bound_port = handle
        .tcpip_forward(bind_address.clone(), u32::from(bind_port))
        .await
        .map_err(|e| {
            SshError::Transport(format!(
                "remote tcpip_forward {bind_address}:{bind_port} failed: {e}"
            ))
        })?;

    let effective_port = if bound_port == 0 {
        bind_port
    } else {
        bound_port as u16
    };

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let cancel_addr = bind_address.clone();
    tokio::spawn(async move {
        let _ = shutdown_rx.changed().await;
        let _ = handle
            .cancel_tcpip_forward(cancel_addr, u32::from(effective_port))
            .await;
    });

    Ok(RunningTunnel {
        info: ActiveTunnelInfo {
            id: Uuid::new_v4(),
            spec: TunnelKind::Remote {
                bind_address: bind_address.clone(),
                bind_port: effective_port,
                target_host,
                target_port,
            },
            bound_addr: format!("{bind_address}:{effective_port}"),
        },
        shutdown_tx,
    })
}

/// Parsed RFC 1928 SOCKS5 destination address & port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Target {
    pub host: String,
    pub port: u16,
}

/// Parses the address portion of an RFC 1928 SOCKS5 CONNECT request (`ATYP + ADDR + PORT`).
pub fn parse_socks5_address(atyp: u8, payload: &[u8]) -> Result<Socks5Target> {
    match atyp {
        0x01 => {
            if payload.len() < 6 {
                return Err(SshError::Transport("truncated SOCKS5 IPv4 request".into()));
            }
            let ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let port = u16::from_be_bytes([payload[4], payload[5]]);
            Ok(Socks5Target {
                host: ip.to_string(),
                port,
            })
        }
        0x03 => {
            if payload.is_empty() {
                return Err(SshError::Transport("truncated SOCKS5 domain length".into()));
            }
            let len = payload[0] as usize;
            if payload.len() < 1 + len + 2 {
                return Err(SshError::Transport(
                    "truncated SOCKS5 domain request".into(),
                ));
            }
            let host = String::from_utf8(payload[1..1 + len].to_vec())
                .map_err(|_| SshError::Transport("invalid UTF-8 domain in SOCKS5".into()))?;
            let port = u16::from_be_bytes([payload[1 + len], payload[2 + len]]);
            Ok(Socks5Target { host, port })
        }
        0x04 => {
            if payload.len() < 18 {
                return Err(SshError::Transport("truncated SOCKS5 IPv6 request".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([payload[16], payload[17]]);
            Ok(Socks5Target {
                host: ip.to_string(),
                port,
            })
        }
        other => Err(SshError::Transport(format!(
            "unsupported SOCKS5 address type {other:#x}"
        ))),
    }
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    handle: Arc<client::Handle<TermishClientHandler>>,
) -> Result<()> {
    // 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?;
    if header[0] != 0x05 {
        return Err(SshError::Transport("not SOCKS5".into()));
    }
    let mut methods = vec![0u8; header[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?;
    // Respond: VER=5, METHOD=0 (No Authentication Required)
    stream
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?;

    // 2. Request: VER(1) CMD(1) RSV(1) ATYP(1)
    let mut req = [0u8; 4];
    stream
        .read_exact(&mut req)
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(SshError::Transport(
            "only SOCKS5 CONNECT is supported".into(),
        ));
    }

    let addr_buf = match req[3] {
        0x01 => {
            let mut b = vec![0u8; 6];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?;
            b
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?;
            let mut combined = Vec::with_capacity(1 + rest.len());
            combined.push(len[0]);
            combined.extend_from_slice(&rest);
            combined
        }
        0x04 => {
            let mut b = vec![0u8; 18];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?;
            b
        }
        other => {
            return Err(SshError::Transport(format!(
                "unsupported SOCKS5 ATYP {other:#x}"
            )));
        }
    };

    let target = parse_socks5_address(req[3], &addr_buf)?;
    let channel = match handle
        .channel_open_direct_tcpip(
            target.host,
            u32::from(target.port),
            peer.ip().to_string(),
            u32::from(peer.port()),
        )
        .await
    {
        Ok(ch) => ch,
        Err(err) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(SshError::Transport(format!("SOCKS5 connect failed: {err}")));
        }
    };

    // Success reply
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?;

    let mut ssh_stream = channel.into_stream();
    let _ = copy_bidirectional(&mut stream, &mut ssh_stream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5_ipv4_domain_and_ipv6_targets() {
        let v4 = parse_socks5_address(0x01, &[10, 0, 12, 40, 0x15, 0x38]).unwrap();
        assert_eq!(
            v4,
            Socks5Target {
                host: "10.0.12.40".into(),
                port: 5432,
            }
        );

        let mut dom = vec![11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&443u16.to_be_bytes());
        let parsed_dom = parse_socks5_address(0x03, &dom).unwrap();
        assert_eq!(
            parsed_dom,
            Socks5Target {
                host: "example.com".into(),
                port: 443,
            }
        );

        let mut v6 = Ipv6Addr::LOCALHOST.octets().to_vec();
        v6.extend_from_slice(&8080u16.to_be_bytes());
        let parsed_v6 = parse_socks5_address(0x04, &v6).unwrap();
        assert_eq!(
            parsed_v6,
            Socks5Target {
                host: "::1".into(),
                port: 8080,
            }
        );
    }
}
