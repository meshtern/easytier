//! EasyTier packet framing over a classified WireGuard UDP session.
//! Keep the UDP layer alive for the duration of the tunnel.
use std::{
    collections::hash_map::DefaultHasher, hash::Hasher, net::SocketAddr, sync::Mutex,
    time::Duration,
};

use boringtun::{
    noise::{Tunn, TunnResult, errors::WireGuardError},
    x25519::{PublicKey, StaticSecret},
};
use bytes::BytesMut;
use easytier_proto::common::{TunnelInfo, Url};
use futures::{SinkExt, StreamExt, channel::mpsc};
use tokio::time;

use crate::{
    packet::{PEER_MANAGER_HEADER_SIZE, WG_TUNNEL_HEADER_SIZE, ZCPacket, ZCPacketType},
    socket::udp::{MAX_UDP_SESSION_DATAGRAM_SIZE, UdpSessionKind, UdpSessionSocket},
    tunnel::{SplitTunnel, StreamItem, Tunnel, TunnelError},
};

const OVERHEAD: usize = 32;
const MAX_PLAINTEXT: usize = MAX_UDP_SESSION_DATAGRAM_SIZE - OVERHEAD;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct WgConfig {
    secret: StaticSecret,
    peer: PublicKey,
}

impl WgConfig {
    pub fn new(private_key: [u8; 32], peer_public_key: [u8; 32]) -> Self {
        Self {
            secret: private_key.into(),
            peer: peer_public_key.into(),
        }
    }

    pub fn new_internal(private_key: [u8; 32], peer_private_key: [u8; 32]) -> Self {
        Self::new(
            private_key,
            PublicKey::from(&StaticSecret::from(peer_private_key)).to_bytes(),
        )
    }

    /// Compatibility with EasyTier's shared network identity. New peers can
    /// supply independent WireGuard keys via new().
    pub fn new_from_network_identity(name: &str, secret: &str) -> Self {
        let mut digest = [0; 32];
        let mut hasher = DefaultHasher::new();
        hasher.write(name.as_bytes());
        hasher.write(secret.as_bytes());
        for end in (8..=32).step_by(8) {
            digest[end - 8..end].copy_from_slice(&hasher.finish().to_be_bytes());
            hasher.write(&digest[..end]);
        }
        Self::new_internal(digest, digest)
    }
}

struct WgTunnel {
    info: TunnelInfo,
    parts: Mutex<Option<SplitTunnel>>,
}

impl Tunnel for WgTunnel {
    fn info(&self) -> Option<TunnelInfo> {
        Some(self.info.clone())
    }

    fn split(&self) -> SplitTunnel {
        self.parts
            .lock()
            .unwrap()
            .take()
            .expect("WireGuard tunnel already split")
    }
}

/// Initiate a handshake and wait for an authenticated response.
pub async fn upgrade_connected(
    session: impl UdpSessionSocket,
    config: WgConfig,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    upgrade(session, config, true).await
}

/// Respond to the handshake on a session accepted by UdpSessionLayer.
pub async fn upgrade_accepted(
    session: impl UdpSessionSocket,
    config: WgConfig,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    upgrade(session, config, false).await
}

fn wg_url(addr: SocketAddr) -> Url {
    Url {
        url: format!("wg://{addr}"),
    }
}

async fn upgrade(
    session: impl UdpSessionSocket,
    config: WgConfig,
    initiate: bool,
) -> Result<Box<dyn Tunnel>, TunnelError> {
    if session.kind() != UdpSessionKind::WireGuard {
        return Err(TunnelError::InvalidProtocol(
            "expected WireGuard UDP session".into(),
        ));
    }
    let remote = session.peer_addr()?;
    let info = TunnelInfo {
        tunnel_type: "wg".into(),
        local_addr: Some(wg_url(session.local_addr()?)),
        remote_addr: Some(wg_url(remote)),
        resolved_remote_addr: Some(wg_url(remote)),
    };
    let mut peer = Peer {
        session,
        remote,
        tunn: Tunn::new(config.secret, config.peer, None, None, rand::random(), None),
        input: vec![0; MAX_UDP_SESSION_DATAGRAM_SIZE],
        output: vec![0; MAX_UDP_SESSION_DATAGRAM_SIZE],
        timer: time::interval(Duration::from_millis(250)),
    };
    let (mut incoming, reader) = mpsc::channel(128);
    let (writer, mut outgoing) = mpsc::channel(128);
    time::timeout(HANDSHAKE_TIMEOUT, async {
        if initiate {
            let result = peer
                .tunn
                .format_handshake_initiation(&mut peer.output, false);
            send_network(&peer.session, result).await?;
        }
        while peer.tunn.time_since_last_handshake().is_none() {
            peer.step(&mut outgoing, &mut incoming).await?;
        }
        Ok::<_, TunnelError>(())
    })
    .await??;

    tokio::spawn(async move {
        loop {
            match peer.step(&mut outgoing, &mut incoming).await {
                Ok(()) => {}
                Err(TunnelError::Shutdown) => return,
                Err(err) => {
                    let _ = incoming.send(Err(err)).await;
                    return;
                }
            }
        }
    });
    let sink = writer
        .sink_map_err(|_| TunnelError::Shutdown)
        .with(|packet: ZCPacket| std::future::ready(frame(packet)));
    Ok(Box::new(WgTunnel {
        info,
        parts: Mutex::new(Some((Box::pin(reader), Box::pin(sink)))),
    }))
}

fn frame(packet: ZCPacket) -> Result<ZCPacket, TunnelError> {
    if packet.buf_len() < packet.payload_offset() {
        return Err(TunnelError::InvalidPacket("missing peer header".into()));
    }
    let mut packet = packet.convert_type(ZCPacketType::WG);
    let len = packet.buf_len();
    if len > MAX_PLAINTEXT {
        return Err(TunnelError::ExceedMaxPacketSize(MAX_PLAINTEXT, len));
    }
    // EasyTier uses a synthetic IPv4 header around the peer header and payload.
    let header = &mut packet.mut_wg_tunnel_header().unwrap().ipv4_header;
    header.fill(0);
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    header[8] = 64;
    Ok(packet)
}

async fn send_network(
    session: &impl UdpSessionSocket,
    result: TunnResult<'_>,
) -> Result<(), TunnelError> {
    match result {
        TunnResult::WriteToNetwork(data) => {
            session.send(data).await?;
        }
        TunnResult::Done => {}
        TunnResult::Err(error) => return Err(TunnelError::ProtocolError(format!("{error:?}"))),
        _ => {
            return Err(TunnelError::InternalError(
                "unexpected WireGuard output".into(),
            ));
        }
    }
    Ok(())
}

struct Peer<S> {
    session: S,
    remote: SocketAddr,
    tunn: Tunn,
    input: Vec<u8>,
    output: Vec<u8>,
    timer: time::Interval,
}

impl<S: UdpSessionSocket> Peer<S> {
    async fn step(
        &mut self,
        outgoing: &mut mpsc::Receiver<ZCPacket>,
        incoming: &mut mpsc::Sender<StreamItem>,
    ) -> Result<(), TunnelError> {
        let len = tokio::select! {
            packet = outgoing.next() => {
                let packet = packet.ok_or(TunnelError::Shutdown)?;
                let result = self.tunn.encapsulate(&packet.into_bytes(), &mut self.output);
                return send_network(&self.session, result).await;
            }
            len = self.session.recv(&mut self.input) => len?,
            _ = self.timer.tick() => {
                let result = match self.tunn.update_timers(&mut self.output) {
                    TunnResult::Err(WireGuardError::ConnectionExpired) => self.tunn.format_handshake_initiation(&mut self.output, false),
                    result => result,
                };
                return send_network(&self.session, result).await;
            }
        };

        let mut result =
            self.tunn
                .decapsulate(Some(self.remote.ip()), &self.input[..len], &mut self.output);
        loop {
            match result {
                TunnResult::WriteToNetwork(data) => {
                    self.session.send(data).await?;
                    // Drain any packets BoringTun queued during the handshake.
                    result = self.tunn.decapsulate(None, &[], &mut self.output);
                }
                TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                    let offset = match data.first().map(|byte| byte >> 4) {
                        Some(4) => WG_TUNNEL_HEADER_SIZE,
                        Some(6) => 40,
                        _ => return Ok(()),
                    };
                    if data.len() < offset + PEER_MANAGER_HEADER_SIZE {
                        return Ok(());
                    }
                    let mut buf =
                        BytesMut::with_capacity(WG_TUNNEL_HEADER_SIZE + data.len() - offset);
                    buf.resize(WG_TUNNEL_HEADER_SIZE, 0);
                    buf.extend_from_slice(&data[offset..]);
                    let packet = ZCPacket::new_from_buf(buf, ZCPacketType::WG);
                    incoming
                        .send(Ok(packet))
                        .await
                        .map_err(|_| TunnelError::Shutdown)?;
                    return Ok(());
                }
                TunnResult::Done | TunnResult::Err(_) => return Ok(()),
            }
        }
    }
}
