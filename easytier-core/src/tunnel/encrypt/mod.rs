use crate::{config::EncryptionAlgorithm, packet::ZCPacket};
use std::{collections::hash_map::DefaultHasher, hash::Hasher, sync::Arc};

#[cfg(feature = "aes-gcm")]
pub mod aes_gcm;
#[cfg(feature = "chacha20")]
pub mod chacha20;
pub mod xor;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("packet is too short. len: {0}")]
    PacketTooShort(usize),
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("invalid encryption algorithm: {0}")]
    InvalidAlgorithm(String),
    #[error("encryption algorithm is unavailable in this build: {0}")]
    AlgorithmUnavailable(String),
}

pub trait Encryptor: Send + Sync + 'static {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error>;
    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        _nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.encrypt(zc_packet)
    }
}

pub struct NullCipher;

struct UnsupportedCipher {
    algorithm: String,
    unavailable: bool,
}

pub fn derive_key_128(secret: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    key[0..8].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key[0..8]);
    key[8..16].copy_from_slice(&hasher.finish().to_be_bytes());
    hasher.write(&key);
    key
}

pub fn derive_key_256(secret: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut hasher = DefaultHasher::new();
    hasher.write(secret.as_bytes());
    hasher.write(b"easytier-256bit-key");
    for i in 0..4 {
        let chunk_start = i * 8;
        let chunk_end = chunk_start + 8;
        hasher.write(&key[0..chunk_start]);
        hasher.write(&[i as u8]);
        key[chunk_start..chunk_end].copy_from_slice(&hasher.finish().to_be_bytes());
    }
    key
}

impl Encryptor for NullCipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        let pm_header = zc_packet.peer_manager_header().unwrap();
        if pm_header.is_encrypted() {
            Err(Error::DecryptionFailed)
        } else {
            Ok(())
        }
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Ok(())
    }
}

impl UnsupportedCipher {
    fn error(&self) -> Error {
        if self.unavailable {
            Error::AlgorithmUnavailable(self.algorithm.clone())
        } else {
            Error::InvalidAlgorithm(self.algorithm.clone())
        }
    }
}

impl Encryptor for UnsupportedCipher {
    fn decrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }

    fn encrypt(&self, _zc_packet: &mut ZCPacket) -> Result<(), Error> {
        Err(self.error())
    }
}

pub(super) fn effective_algorithm_uses_xor(algorithm: &str) -> bool {
    algorithm.parse() == Ok(EncryptionAlgorithm::Xor)
}

/// Unknown and uncompiled algorithms return an explicit error on use.
pub fn create_encryptor(
    algorithm: &str,
    key_128: [u8; 16],
    #[cfg_attr(
        not(any(feature = "aes-gcm", feature = "chacha20")),
        allow(unused_variables)
    )]
    key_256: [u8; 32],
) -> Arc<dyn Encryptor> {
    match algorithm.parse() {
        Ok(EncryptionAlgorithm::Xor) => Arc::new(xor::XorCipher::new(&key_128)),
        #[cfg(feature = "aes-gcm")]
        Ok(EncryptionAlgorithm::AesGcm) => Arc::new(aes_gcm::AesGcmCipher::new_128(key_128)),
        #[cfg(feature = "aes-gcm")]
        Ok(EncryptionAlgorithm::Aes256Gcm) => Arc::new(aes_gcm::AesGcmCipher::new_256(key_256)),
        #[cfg(feature = "chacha20")]
        Ok(EncryptionAlgorithm::ChaCha20) => Arc::new(chacha20::ChaCha20Cipher::new(key_256)),
        #[cfg(not(all(feature = "aes-gcm", feature = "chacha20")))]
        Ok(disabled) => Arc::new(UnsupportedCipher {
            algorithm: disabled.to_string(),
            unavailable: true,
        }),
        Err(_) => Arc::new(UnsupportedCipher {
            algorithm: algorithm.to_owned(),
            unavailable: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_secret_key_derivation_is_stable() {
        assert_eq!(
            derive_key_128("secret"),
            [
                86, 90, 25, 219, 78, 240, 193, 33, 168, 172, 88, 14, 218, 248, 78, 166,
            ]
        );
        assert_eq!(
            derive_key_256("secret"),
            [
                199, 205, 248, 94, 194, 101, 97, 138, 79, 69, 167, 248, 140, 5, 165, 163, 192, 139,
                166, 217, 166, 152, 28, 230, 146, 109, 150, 196, 66, 242, 231, 140,
            ]
        );
    }

    #[test]
    fn effective_algorithm_only_reports_explicit_xor() {
        assert!(effective_algorithm_uses_xor("xor"));
        assert!(!effective_algorithm_uses_xor(""));
        assert!(!effective_algorithm_uses_xor("unsupported"));
        assert!(!effective_algorithm_uses_xor("aes-gcm"));
    }

    #[test]
    fn factory_honors_compiled_algorithms() {
        for (name, enabled) in [
            ("xor", true),
            ("aes-gcm", cfg!(feature = "aes-gcm")),
            ("aes-256-gcm", cfg!(feature = "aes-gcm")),
            ("chacha20-poly1305", cfg!(feature = "chacha20")),
        ] {
            let cipher = create_encryptor(name, [1; 16], [2; 32]);
            let mut packet = ZCPacket::new_with_payload(b"message");
            packet.fill_peer_manager_hdr(1, 2, 1);
            if !enabled {
                assert!(matches!(
                    cipher.encrypt(&mut packet),
                    Err(Error::AlgorithmUnavailable(_))
                ));
                continue;
            }
            cipher.encrypt(&mut packet).unwrap();
            assert_ne!(packet.payload(), b"message");
            cipher.decrypt(&mut packet).unwrap();
            assert_eq!(packet.payload(), b"message");
        }
        assert!(matches!(
            create_encryptor("rot13", [0; 16], [0; 32]).encrypt(&mut ZCPacket::new_nic_packet()),
            Err(Error::InvalidAlgorithm(_))
        ));
    }
}
