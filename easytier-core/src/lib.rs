#[cfg(all(feature = "system-certificates", target_os = "android"))]
compile_error!("the system-certificates feature is not supported on Android");

#[cfg_attr(not(feature = "node"), path = "config/encryption.rs")]
pub mod config;
#[cfg(feature = "node")]
pub mod connectivity;
#[cfg(feature = "node")]
pub mod events;
#[cfg(feature = "node")]
pub mod foundation;
#[cfg(feature = "node")]
pub mod gateway;
#[cfg(feature = "node")]
pub mod host;
#[cfg(feature = "node")]
pub mod instance;
#[cfg(feature = "node")]
pub mod listener;
#[cfg(feature = "management-rpc")]
pub mod management;
pub mod packet;
#[cfg(feature = "node")]
pub mod peers;
#[cfg(feature = "node")]
pub mod process_runtime;
#[cfg(feature = "node")]
pub mod rpc;
pub mod socket;
pub mod tunnel;

// The UDP listener and dialer use the factory's blanket STUN responder.
#[cfg(not(feature = "node"))]
#[path = "connectivity/stun/responder.rs"]
mod stun_responder;

#[cfg(not(feature = "node"))]
mod foundation {
    pub(crate) use tokio::time;
}

#[cfg(all(feature = "node", any(test, target_os = "wasi")))]
pub mod wasi;

pub(crate) use easytier_proto as proto;
