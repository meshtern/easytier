# MeshTern Community Edition transport engine

This Rust workspace is a transport-only fork of [EasyTier/EasyTier](https://github.com/EasyTier/EasyTier), distributed under the [GNU LGPL-3.0](LICENSE). It provides libraries for MeshTern embedders. The application owns socket policy, routing, key provisioning and the Tokio runtime.

- **easytier-core** builds an `rlib` with packet layouts, TCP framing, UDP session multiplexing, STUN responses and packet encryption.
- **easytier-proto** provides `common::{Url, TunnelInfo, CompressionAlgoPb}` under its default `transport` feature. The types use the original protobuf field numbers and enum values. Builds require no code generation, schema downloads or `protoc`.

## Features

| Core feature | Behavior |
| --- | --- |
| `chacha20` (default) | ChaCha20-Poly1305 packet encryption |
| `aes-gcm` | AES-128-GCM and AES-256-GCM |
| `wireguard` | BoringTun tunnels, multi-client IPv4 engine and a Tokio UDP socket adapter |
| `kernel-wireguard` | Enables `wireguard` and adds the Linux kernel interface API on Linux |

MeshTern's minimal profile uses `default-features = false, features = ["chacha20"]`. Select the algorithm explicitly when constructing an encryptor. The configuration enum retains the upstream AES-GCM default and legacy spelling aliases. XOR is retained for compatibility and provides no secure encryption.

The UDP layer applies the host's `VirtualUdpSocket::allows_session_source` policy before allocating inbound sessions. Its 1,024-entry receive queue reserves four entries for reliable traffic. Raw WireGuard demultiplexing remains available in the minimal profile. `UdpPacketType::WireGuard` denotes a local classification only. WireGuard packets retain their own headers.

## WireGuard integration

- **Tunnels** — Use `UdpSessionProtocol::WireGuard` with `UdpSessionLayer`. Enable classified acceptance before dialing. Pass the dialed and accepted sessions to `wireguard::tunnel::{upgrade_connected, upgrade_accepted}` with a `WgConfig` for each peer. Both upgrades wait for handshake confirmation. Keep the layer alive while using the resulting `Tunnel`. Sessions from `UdpSessionDialer` and `UdpSessionSocketListener` retain their own layer.
- **Multi-client IPv4** — `wireguard::engine::WireGuardEngine::new` returns the shared engine and an accepted-session receiver. Register names and public keys with `add_client`, spawn one `run_timers` task and pass datagrams with their source addresses to `handle_datagram`. Each confirmed session has its own packet channels, generation and endpoint updates. The host enforces allowed IPs. Drop the last outbound sender to retire a session, use `remove_client` to revoke a slot, and call `cancel` on shutdown.
- **Linux kernel** — Build peer and interface settings with `wireguard::kernel::{client_peer, client_config}`. The privileged `configure` call creates or reconfigures the named interface and replaces its addresses and peers. The returned `WGApi<Kernel>` supports peer updates and interface removal through `WireguardInterfaceApi`. Use `configure_split_routes` separately when an existing route reaches the peer endpoint.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p easytier-core --no-default-features --features chacha20
cargo clippy -p easytier-core --all-features --all-targets -- -D warnings
cargo test -p easytier-core --all-features
```

Tests use loopback UDP for WireGuard and inspect kernel configuration without creating interfaces or modifying routes. The [licenses directory](licenses) preserves the additional upstream license notices.
