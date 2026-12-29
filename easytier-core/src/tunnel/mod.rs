//! Shared tunnel contract, stream framing and packet encryption.
use std::{fmt::Debug, pin::Pin};

use crate::packet::ZCPacket;
pub use crate::socket::IpVersion;
use easytier_proto::common::TunnelInfo;
use futures::{Sink, Stream};
use tokio::time::error::Elapsed;

pub mod buf;
mod encrypt;
pub use encrypt::{Encryptor, NullCipher, create_encryptor, derive_key_128, derive_key_256};
pub mod framed;
pub mod udp;

/// Reports whether the configured name resolves to the insecure XOR cipher.
pub fn effective_encryption_uses_xor(algorithm: &str) -> bool {
    encrypt::effective_algorithm_uses_xor(algorithm)
}

#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    #[error("io error: {0}")]
    IOError(#[from] std::io::Error),
    #[error("invalid packet. msg: {0}")]
    InvalidPacket(String),
    #[error("exceed max packet size. max: {0}, input: {1}")]
    ExceedMaxPacketSize(usize, usize),
    #[error("invalid protocol: {0}")]
    InvalidProtocol(String),
    #[error("invalid addr: {0}")]
    InvalidAddr(String),
    #[error("internal error {0}")]
    InternalError(String),
    #[error("conn id not match, expect: {0}, actual: {1}")]
    ConnIdNotMatch(u32, u32),
    #[error("buffer full")]
    BufferFull,
    #[error("timeout")]
    Timeout(#[from] Elapsed),
    #[error("anyhow error: {0}")]
    Anyhow(#[from] anyhow::Error),
    #[error("shutdown")]
    Shutdown,
    #[error("no dns record found")]
    NoDnsRecordFound(IpVersion),
    #[error("{0}")]
    ProtocolError(String),
    #[error("tunnel error: {0}")]
    TunError(String),
}

pub type StreamT = ZCPacket;
pub type StreamItem = Result<StreamT, TunnelError>;
pub type SinkItem = ZCPacket;
pub type SinkError = TunnelError;

pub trait ZCPacketStream: Stream<Item = StreamItem> + Send {}
impl<T> ZCPacketStream for T where T: Stream<Item = StreamItem> + Send {}

pub trait ZCPacketSink: Sink<SinkItem, Error = SinkError> + Send {}
impl<T> ZCPacketSink for T where T: Sink<SinkItem, Error = SinkError> + Send {}

pub type SplitTunnel = (Pin<Box<dyn ZCPacketStream>>, Pin<Box<dyn ZCPacketSink>>);

#[auto_impl::auto_impl(Box, Arc)]
pub trait Tunnel: Send {
    fn split(&self) -> SplitTunnel;
    fn info(&self) -> Option<TunnelInfo>;
}

impl std::fmt::Debug for dyn Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("info", &self.info())
            .finish()
    }
}
