//! Shared IPv4 WireGuard engine. Feed datagrams from a host-owned socket and
//! run one timer loop per engine. The host applies its own allowed-IP policy.

use atomic_shim::AtomicU64;
use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::socket::udp::VirtualUdpSocket;
use boringtun::{
    noise::{
        Packet, Tunn, TunnResult, errors::WireGuardError, handshake::parse_handshake_anon,
        rate_limiter::RateLimiter,
    },
    x25519::{PublicKey, StaticSecret},
};
use tokio::{
    sync::{Mutex, mpsc, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const MIN_WIREGUARD_PACKET_CAPACITY: usize = 148;
// We pre-verify through this shared limiter and BoringTun verifies again inside
// each Tunn. Doubling the threshold preserves the intended 100 datagrams/s
// transition to cookies while retaining the upstream security ordering.
const DOUBLE_VERIFY_HANDSHAKE_LIMIT: u64 = 200;
const TIMER_INTERVAL: Duration = Duration::from_millis(250);
const CLIENT_PACKET_CAPACITY: usize = 128;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub name: String,
    pub public_key: [u8; 32],
}

/// A confirmed session. Dropping the last outbound sender retires this generation.
pub struct ClientSessionHandle {
    pub client_name: String,
    pub generation: u64,
    pub endpoint: watch::Receiver<SocketAddr>,
    pub from_client: mpsc::Receiver<Vec<u8>>,
    pub to_client: mpsc::Sender<Vec<u8>>,
}

struct ClientSession {
    generation: u64,
    endpoint: Endpoint,
    endpoint_updates: watch::Sender<SocketAddr>,
    tunnel: Tunn,
    from_client: mpsc::Sender<Vec<u8>>,
    pending: Option<ClientSessionHandle>,
    drain_capacity: usize,
    tasks: JoinSet<()>,
}

struct ClientSlot {
    client: ClientConfig,
    index: u32,
    next_generation: AtomicU64,
    session: Mutex<Option<ClientSession>>,
    retired: AtomicBool,
}

#[derive(Default)]
struct EngineSlots {
    by_name: HashMap<String, Arc<ClientSlot>>,
    by_public_key: HashMap<[u8; 32], Arc<ClientSlot>>,
    by_index: HashMap<u32, Arc<ClientSlot>>,
    free_indices: BTreeSet<u32>,
    highest_index: u32,
}

impl EngineSlots {
    fn allocate_index(&mut self) -> anyhow::Result<u32> {
        if let Some(index) = self.free_indices.pop_first() {
            return Ok(index);
        }
        let next = self
            .highest_index
            .checked_add(1)
            .filter(|index| *index <= (u32::MAX >> 8))
            .ok_or_else(|| anyhow::anyhow!("WireGuard client index space is exhausted"))?;
        self.highest_index = next;
        Ok(next)
    }
}

struct Endpoint {
    socket: Arc<dyn VirtualUdpSocket>,
    remote: SocketAddr,
}

impl ClientSession {
    fn update_endpoint(&mut self, socket: Arc<dyn VirtualUdpSocket>, remote: SocketAddr) {
        let changed = self.endpoint.remote != remote;
        self.endpoint = Endpoint { socket, remote };
        if changed {
            self.endpoint_updates.send_replace(remote);
        }
    }
}

pub struct WireGuardEngine {
    server_private: StaticSecret,
    server_public: PublicKey,
    rate_limiter: Arc<RateLimiter>,
    slots: RwLock<EngineSlots>,
    accepted: mpsc::Sender<ClientSessionHandle>,
    cancel: CancellationToken,
}

impl WireGuardEngine {
    pub fn new(server_private: [u8; 32]) -> (Arc<Self>, mpsc::Receiver<ClientSessionHandle>) {
        let server_private = StaticSecret::from(server_private);
        let server_public = PublicKey::from(&server_private);
        let (accepted, sessions) = mpsc::channel(CLIENT_PACKET_CAPACITY);
        let engine = Arc::new(Self {
            server_private,
            server_public,
            rate_limiter: Arc::new(RateLimiter::new(
                &server_public,
                DOUBLE_VERIFY_HANDSHAKE_LIMIT,
            )),
            slots: RwLock::new(EngineSlots::default()),
            accepted,
            cancel: CancellationToken::new(),
        });
        (engine, sessions)
    }

    pub fn add_client(&self, client: ClientConfig) -> anyhow::Result<()> {
        let public = client.public_key;
        let name = client.name.clone();
        let mut slots = self.slots.write().unwrap();
        if slots.by_name.contains_key(&name) || slots.by_public_key.contains_key(&public) {
            anyhow::bail!("WireGuard client {name} already exists");
        }
        let index = slots.allocate_index()?;
        let slot = Arc::new(ClientSlot {
            client,
            index,
            next_generation: AtomicU64::new(1),
            session: Mutex::new(None),
            retired: AtomicBool::new(false),
        });
        slots.by_name.insert(name, slot.clone());
        slots.by_public_key.insert(public, slot.clone());
        slots.by_index.insert(index, slot);
        Ok(())
    }

    /// Remove the slot and disconnect its current session.
    pub async fn remove_client(&self, name: &str) -> bool {
        let slot = {
            let mut slots = self.slots.write().unwrap();
            slots.by_name.remove(name).inspect(|slot| {
                slot.retired.store(true, Ordering::Relaxed);
                let public = slot.client.public_key;
                slots.by_public_key.remove(&public);
                slots.by_index.remove(&slot.index);
                slots.free_indices.insert(slot.index);
            })
        };
        let Some(slot) = slot else {
            return false;
        };
        let expired = slot.session.lock().await.take();
        Self::retire_session(expired);
        true
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Snapshot of confirmed sessions, excluding slots currently processing packets.
    pub fn connection_count(&self) -> u32 {
        let slots = self.slots.read().unwrap();
        slots
            .by_index
            .values()
            .filter(|slot| {
                slot.session.try_lock().is_ok_and(|guard| {
                    guard
                        .as_ref()
                        .is_some_and(|session| session.pending.is_none())
                })
            })
            .count() as u32
    }

    /// Pass the original source address so cookie verification and roaming use the same peer.
    pub async fn handle_datagram(
        self: &Arc<Self>,
        socket: Arc<dyn VirtualUdpSocket>,
        remote: SocketAddr,
        datagram: &[u8],
    ) {
        if self.cancel.is_cancelled() || !socket.allows_session_source(remote) {
            return;
        }
        let mut cookie = [0u8; MIN_WIREGUARD_PACKET_CAPACITY];
        let parsed = match self
            .rate_limiter
            .verify_packet(Some(remote.ip()), datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(reply)) => {
                let _ = socket.send_to(reply, remote).await;
                return;
            }
            Err(_) => return,
        };
        let slot = match &parsed {
            Packet::HandshakeInit(init) => {
                parse_handshake_anon(&self.server_private, &self.server_public, init)
                    .ok()
                    .and_then(|handshake| {
                        self.slots
                            .read()
                            .unwrap()
                            .by_public_key
                            .get(&handshake.peer_static_public)
                            .cloned()
                    })
            }
            Packet::HandshakeResponse(response) => self.slot_by_receiver(response.receiver_idx),
            Packet::PacketCookieReply(reply) => self.slot_by_receiver(reply.receiver_idx),
            Packet::PacketData(data) => self.slot_by_receiver(data.receiver_idx),
        };
        let Some(slot) = slot else { return };

        let mut session = slot.session.lock().await;
        // Check after acquiring the lock: remove_client retires the slot
        // and drains the session under this same lock, so a datagram that
        // raced with removal cannot resurrect a session here.
        if slot.retired.load(Ordering::Relaxed) || self.cancel.is_cancelled() {
            return;
        }
        if session.is_none() {
            if !matches!(parsed, Packet::HandshakeInit(_)) {
                return;
            }
            *session = Some(self.new_session(&slot, socket.clone(), remote));
        }
        let current = session.as_mut().expect("created above");
        let is_data = matches!(&parsed, Packet::PacketData(_));
        let is_handshake_response = matches!(&parsed, Packet::HandshakeResponse(_));

        // The shared pre-verification establishes the correct upstream order.
        // Tunn::decapsulate performs a second MAC/cookie check because the
        // dependency's verified-dispatch method is not public. Size the first
        // output to the datagram: unauthenticated transport packets must not
        // amplify a tiny allocation into a full-size IP buffer.
        let mut output = vec![0u8; datagram.len().max(MIN_WIREGUARD_PACKET_CAPACITY)];
        let mut result = current
            .tunnel
            .decapsulate(Some(remote.ip()), datagram, &mut output);
        let mut first_result = true;
        loop {
            match result {
                TunnResult::Done => {
                    if is_data {
                        current.update_endpoint(socket.clone(), remote);
                        self.activate_client(current);
                    }
                    current.drain_capacity = MIN_WIREGUARD_PACKET_CAPACITY;
                    break;
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    let expired = session.take();
                    drop(session);
                    Self::retire_session(expired);
                    return;
                }
                TunnResult::Err(_) => break,
                TunnResult::WriteToNetwork(packet) => {
                    if (first_result && is_handshake_response && is_transport_data_packet(packet))
                        || is_handshake_response_packet(packet)
                    {
                        current.update_endpoint(socket.clone(), remote);
                    }
                    let _ = socket.send_to(packet, remote).await;

                    // BoringTun queues a packet while it establishes a
                    // session. Its contract requires empty decapsulate calls
                    // after every network write until Done releases that queue.
                    first_result = false;
                    if output.len() < current.drain_capacity {
                        output.resize(current.drain_capacity, 0);
                    }
                    result = current.tunnel.decapsulate(None, &[], &mut output);
                }
                TunnResult::WriteToTunnelV4(packet, _) => {
                    current.update_endpoint(socket.clone(), remote);
                    self.activate_client(current);
                    match current.from_client.try_send(packet.to_vec()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!(
                                client = %slot.client.name,
                                "dropping WireGuard packet because the client queue is full"
                            );
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            let generation = current.generation;
                            drop(session);
                            Self::expire_if_current(slot, generation).await;
                            return;
                        }
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(_, _) => {
                    // This engine exposes only IPv4 traffic.
                    break;
                }
            }
        }
    }

    fn activate_client(&self, session: &mut ClientSession) {
        let Some(handle) = session.pending.take() else {
            return;
        };
        // Never stall other clients on a slow consumer. Dropping the unclaimed
        // handle closes its send channel and retires this generation.
        if let Err(err) = self.accepted.try_send(handle) {
            tracing::debug!(%err, "WireGuard session was not accepted");
        }
    }

    fn slot_by_receiver(&self, receiver: u32) -> Option<Arc<ClientSlot>> {
        self.slots
            .read()
            .unwrap()
            .by_index
            .get(&(receiver >> 8))
            .cloned()
    }

    fn new_session(
        self: &Arc<Self>,
        slot: &Arc<ClientSlot>,
        socket: Arc<dyn VirtualUdpSocket>,
        remote: SocketAddr,
    ) -> ClientSession {
        let generation = slot.next_generation.fetch_add(1, Ordering::Relaxed);
        let (from_client, incoming) = mpsc::channel(CLIENT_PACKET_CAPACITY);
        let (outgoing, mut to_client) = mpsc::channel::<Vec<u8>>(CLIENT_PACKET_CAPACITY);
        let (endpoint_updates, updates) = watch::channel(remote);
        let engine = Arc::downgrade(self);
        let slot_for_task = Arc::downgrade(slot);
        let slot_for_expiry = slot_for_task.clone();
        let mut tasks = JoinSet::new();
        let forward_packets = async move {
            while let Some(payload) = to_client.recv().await {
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let Some(slot) = slot_for_task.upgrade() else {
                    return;
                };
                engine
                    .encapsulate_for_client(&slot, generation, &payload)
                    .await;
            }
        };
        let cancel = self.cancel.clone();
        tasks.spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _ = forward_packets => {},
            }
            if let Some(slot) = slot_for_expiry.upgrade() {
                Self::expire_if_current(slot, generation).await;
            }
        });
        ClientSession {
            generation,
            endpoint: Endpoint { socket, remote },
            endpoint_updates,
            tunnel: Tunn::new(
                self.server_private.clone(),
                PublicKey::from(slot.client.public_key),
                None,
                None,
                slot.index,
                Some(self.rate_limiter.clone()),
            ),
            from_client,
            pending: Some(ClientSessionHandle {
                client_name: slot.client.name.clone(),
                generation,
                endpoint: updates,
                from_client: incoming,
                to_client: outgoing,
            }),
            drain_capacity: MIN_WIREGUARD_PACKET_CAPACITY,
            tasks,
        }
    }

    async fn encapsulate_for_client(
        self: &Arc<Self>,
        slot: &Arc<ClientSlot>,
        generation: u64,
        payload: &[u8],
    ) {
        let mut output = vec![0u8; (payload.len() + 32).max(MIN_WIREGUARD_PACKET_CAPACITY)];
        let mut guard = slot.session.lock().await;
        let Some(session) = guard
            .as_mut()
            .filter(|session| session.generation == generation)
        else {
            return;
        };
        match session.tunnel.encapsulate(payload, &mut output) {
            TunnResult::WriteToNetwork(packet) => {
                if is_handshake_initiation(packet) {
                    session.drain_capacity =
                        session.drain_capacity.max(payload.len().saturating_add(32));
                }
                let endpoint = &session.endpoint;
                let _ = endpoint.socket.send_to(packet, endpoint.remote).await;
            }
            TunnResult::Done => {
                session.drain_capacity =
                    session.drain_capacity.max(payload.len().saturating_add(32));
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                drop(guard);
                Self::expire_if_current(slot.clone(), generation).await;
            }
            _ => {}
        }
    }

    async fn expire_if_current(slot: Arc<ClientSlot>, generation: u64) {
        let expired = slot
            .session
            .lock()
            .await
            .take_if(|session| session.generation == generation);
        Self::retire_session(expired);
    }

    fn retire_session(expired: Option<ClientSession>) {
        if let Some(mut expired) = expired {
            expired.tasks.abort_all();
        }
    }

    /// Run once in a Tokio task until cancel() is called.
    pub async fn run_timers(self: Arc<Self>) {
        let mut interval = tokio::time::interval(TIMER_INTERVAL);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = interval.tick() => {}
            }
            self.rate_limiter.reset_count();
            let slots = self
                .slots
                .read()
                .unwrap()
                .by_index
                .values()
                .cloned()
                .collect::<Vec<_>>();
            for slot in slots {
                let mut output = [0u8; MIN_WIREGUARD_PACKET_CAPACITY];
                let mut guard = slot.session.lock().await;
                let Some(session) = guard.as_mut() else {
                    continue;
                };
                match session.tunnel.update_timers(&mut output) {
                    TunnResult::WriteToNetwork(packet) => {
                        let endpoint = &session.endpoint;
                        let _ = endpoint.socket.send_to(packet, endpoint.remote).await;
                    }
                    TunnResult::Err(WireGuardError::ConnectionExpired) => {
                        let expired = guard.take();
                        drop(guard);
                        Self::retire_session(expired);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn is_handshake_initiation(packet: &[u8]) -> bool {
    packet.len() == 148 && packet.get(..4) == Some(&1u32.to_le_bytes())
}

fn is_handshake_response_packet(packet: &[u8]) -> bool {
    packet.len() == 92 && packet.get(..4) == Some(&2u32.to_le_bytes())
}

fn is_transport_data_packet(packet: &[u8]) -> bool {
    packet.len() >= 32 && packet.get(..4) == Some(&4u32.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(name: &str, seed: u8) -> ClientConfig {
        ClientConfig {
            name: name.to_owned(),
            public_key: PublicKey::from(&StaticSecret::from([seed; 32])).to_bytes(),
        }
    }

    fn slot_index(engine: &WireGuardEngine, name: &str) -> Option<u32> {
        engine
            .slots
            .read()
            .unwrap()
            .by_name
            .get(name)
            .map(|slot| slot.index)
    }

    #[tokio::test]
    async fn remove_client_drops_slot_and_recycles_index() {
        let (engine, _receiver) = WireGuardEngine::new([1; 32]);
        engine.add_client(client("a", 10)).unwrap();
        engine.add_client(client("b", 11)).unwrap();
        assert_eq!(slot_index(&engine, "a"), Some(1));
        assert_eq!(slot_index(&engine, "b"), Some(2));

        assert!(engine.remove_client("a").await);
        assert!(!engine.remove_client("a").await);

        engine.add_client(client("c", 12)).unwrap();
        assert_eq!(slot_index(&engine, "c"), Some(1), "freed index is reused");
        assert!(
            engine.add_client(client("c", 13)).is_err(),
            "duplicate client name is rejected"
        );
        assert!(
            engine.add_client(client("d", 11)).is_err(),
            "duplicate client public key is rejected"
        );

        engine.add_client(client("d", 14)).unwrap();
        assert_eq!(slot_index(&engine, "d"), Some(3));
    }

    use crate::wireguard::tests::socket;
    use tokio::net::UdpSocket;

    async fn handshake(
        engine: &Arc<WireGuardEngine>,
        server: &Arc<UdpSocket>,
        peer: &UdpSocket,
        seed: u8,
    ) -> Tunn {
        let remote = peer.local_addr().unwrap();
        let mut tunnel = Tunn::new(
            StaticSecret::from([seed; 32]),
            engine.server_public,
            None,
            None,
            42,
            None,
        );
        let mut buf = [0; 256];
        let mut response = [0; 256];
        let TunnResult::WriteToNetwork(init) = tunnel.format_handshake_initiation(&mut buf, false)
        else {
            panic!("missing initiation");
        };
        engine.handle_datagram(server.clone(), remote, init).await;
        let (len, addr) = peer.recv_from(&mut response).await.unwrap();
        assert_eq!(addr, server.local_addr().unwrap());
        let TunnResult::WriteToNetwork(confirmation) =
            tunnel.decapsulate(Some(addr.ip()), &response[..len], &mut buf)
        else {
            panic!("missing confirmation");
        };
        engine
            .handle_datagram(server.clone(), remote, confirmation)
            .await;
        tunnel
    }

    #[tokio::test]
    async fn authenticated_roaming_and_generation_rotation_are_per_client() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (engine, mut accepted) = WireGuardEngine::new([1; 32]);
            let timers = tokio::spawn(engine.clone().run_timers());
            engine.add_client(client("a", 10)).unwrap();
            engine.add_client(client("b", 11)).unwrap();
            let server = socket().await;
            let a = socket().await;
            let b = socket().await;
            let mut tunnel = handshake(&engine, &server, &a, 10).await;
            let mut first = accepted.recv().await.unwrap();
            let _other = handshake(&engine, &server, &b, 11).await;
            let mut second = accepted.recv().await.unwrap();
            assert_eq!((&*first.client_name, &*second.client_name), ("a", "b"));
            assert_eq!(engine.connection_count(), 2);

            let roaming = socket().await;
            let remote = roaming.local_addr().unwrap();
            let mut ip = [0u8; 40];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes());
            let mut buf = [0; 256];
            let TunnResult::WriteToNetwork(packet) = tunnel.encapsulate(&ip, &mut buf) else {
                panic!("missing encrypted packet");
            };
            engine.handle_datagram(server.clone(), remote, packet).await;
            assert_eq!(first.from_client.recv().await.unwrap(), ip);
            assert_eq!(*first.endpoint.borrow(), remote);
            assert_eq!(*second.endpoint.borrow(), b.local_addr().unwrap());
            assert!(second.from_client.try_recv().is_err());
            first.to_client.send(ip.to_vec()).await.unwrap();
            let (len, addr) = roaming.recv_from(&mut buf).await.unwrap();
            let mut out = [0; 256];
            let TunnResult::WriteToTunnelV4(reply, _) =
                tunnel.decapsulate(Some(addr.ip()), &buf[..len], &mut out)
            else {
                panic!("missing reply at new endpoint");
            };
            assert_eq!(reply, ip);

            let old_generation = first.generation;
            drop(first.to_client);
            assert!(first.from_client.recv().await.is_none());
            let _new = handshake(&engine, &server, &a, 10).await;
            let next = accepted.recv().await.unwrap();
            assert!(next.generation > old_generation);
            let slot = engine.slots.read().unwrap().by_name["a"].clone();
            WireGuardEngine::expire_if_current(slot, old_generation).await;
            assert_eq!(engine.connection_count(), 2);
            assert!(engine.remove_client("b").await);
            assert!(second.from_client.recv().await.is_none());
            assert_eq!(engine.connection_count(), 1);
            engine.cancel();
            timers.await.unwrap();
            next.to_client.closed().await;
            assert_eq!(engine.connection_count(), 0);
        })
        .await
        .unwrap();
    }
}
