//! Linux WireGuard configuration. Only applying a configuration requires privileges.
use std::net::SocketAddr;

pub use defguard_wireguard_rs::{
    InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi, error::WireguardInterfaceError,
    key::Key, net::IpAddrMask, peer::Peer,
};

/// Build a client configuration without touching the host network.
pub fn client_config(
    name: String,
    private_key: Key,
    address: IpAddrMask,
    port: u16,
    peer: Peer,
) -> InterfaceConfiguration {
    InterfaceConfiguration {
        name,
        prvkey: private_key.to_string(),
        addresses: vec![address],
        port,
        peers: vec![peer],
        mtu: None,
        fwmark: None,
    }
}

/// Peer defaults used by the upstream kernel client integration tests.
pub fn client_peer(public_key: Key, endpoint: SocketAddr, allowed_ips: Vec<IpAddrMask>) -> Peer {
    let mut peer = Peer::new(public_key);
    peer.endpoint = Some(endpoint);
    peer.persistent_keepalive_interval = Some(1);
    peer.allowed_ips = allowed_ips;
    peer
}

/// Create or reconfigure the named interface, replacing its addresses and peers.
/// The caller owns the interface lifetime and can update peers through the returned API.
pub fn configure(
    config: &InterfaceConfiguration,
) -> Result<WGApi<Kernel>, WireguardInterfaceError> {
    let mut api = WGApi::<Kernel>::new(config.name.clone())?;
    api.create_interface()?;
    api.configure_interface(config)?;
    Ok(api)
}

// Defguard also rewrites routes to endpoints. Split tunnels already have a route
// to the endpoint, so supply only the allowed IPs to its routing helper.
fn routing_peers(peers: &[Peer]) -> Vec<Peer> {
    peers
        .iter()
        .cloned()
        .map(|mut peer| {
            peer.endpoint = None;
            peer
        })
        .collect()
}

pub fn configure_split_routes(
    api: &WGApi<Kernel>,
    peers: &[Peer],
) -> Result<(), WireguardInterfaceError> {
    api.configure_peer_routing(&routing_peers(peers))
}

#[test]
fn split_routes_keep_the_configured_endpoint_and_allowed_ips() {
    let endpoint = "127.0.0.1:51820".parse().unwrap();
    let peer = client_peer(
        Key::new([1; 32]),
        endpoint,
        vec!["10.82.0.0/24".parse().unwrap()],
    );
    let config = client_config(
        "wg0".into(),
        Key::new([2; 32]),
        "10.82.0.2/24".parse().unwrap(),
        12345,
        peer,
    );
    let routes = routing_peers(&config.peers);
    assert_eq!(config.peers[0].endpoint, Some(endpoint));
    assert_eq!(config.peers[0].persistent_keepalive_interval, Some(1));
    assert_eq!(config.peers[0].allowed_ips, routes[0].allowed_ips);
    assert_eq!(routes[0].endpoint, None);
    assert_eq!(config.port, 12345);
}
