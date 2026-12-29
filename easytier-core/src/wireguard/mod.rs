pub mod engine;
#[cfg(all(feature = "kernel-wireguard", target_os = "linux"))]
pub mod kernel;
pub mod tunnel;

use crate::socket::udp::VirtualUdpSocket;
use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

#[async_trait::async_trait]
impl VirtualUdpSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.send_to(data, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::tunnel::{WgConfig, upgrade_accepted, upgrade_connected};
    use crate::{
        packet::ZCPacket,
        socket::udp::{UdpSessionLayer, UdpSessionProtocol},
    };
    use futures::{SinkExt, StreamExt};
    use std::{sync::Arc, time::Duration};
    use tokio::{net::UdpSocket, time::timeout};

    pub(super) async fn socket() -> Arc<UdpSocket> {
        Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())
    }

    #[tokio::test]
    async fn classified_udp_tunnels_exchange_framed_packets() {
        timeout(Duration::from_secs(5), async {
            let server = UdpSessionLayer::new(socket().await);
            let client = UdpSessionLayer::new(socket().await);
            let protocol = UdpSessionProtocol::WireGuard;
            server.enable_classified_accept(protocol).unwrap();
            let dialed = client
                .open_classified_session(protocol, server.local_addr().unwrap())
                .unwrap();
            let accept = async {
                let accepted = server.accept_classified_session(protocol).await.unwrap();
                upgrade_accepted(accepted, WgConfig::new_internal([1; 32], [2; 32])).await
            };
            let connect = upgrade_connected(dialed, WgConfig::new_internal([2; 32], [1; 32]));
            let (server_tunnel, client_tunnel) = tokio::try_join!(accept, connect).unwrap();
            assert_eq!(server_tunnel.info().unwrap().tunnel_type, "wg");
            let (mut server_rx, mut server_tx) = server_tunnel.split();
            let (mut client_rx, mut client_tx) = client_tunnel.split();
            let mut packet = ZCPacket::new_with_payload(b"round trip");
            packet.fill_peer_manager_hdr(1, 2, 1);
            client_tx.send(packet).await.unwrap();
            let received = server_rx.next().await.unwrap().unwrap();
            assert_eq!(received.get_src_peer_id(), Some(1));
            server_tx.send(received).await.unwrap();
            assert_eq!(
                client_rx.next().await.unwrap().unwrap().payload(),
                b"round trip"
            );
            let oversized = ZCPacket::new_with_payload(&[0; 8192]);
            assert!(client_tx.send(oversized).await.is_err());
            drop(client_tx);
            drop(server_tx);
            while client.active_classified_session_count()
                + server.active_classified_session_count()
                > 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
