//! Crypto layer interface
//!
//! Position: between the protocol and transport layers
//! Input: plaintext frames encoded by the protocol layer
//! Output: ciphertext, handed to the transport layer for sending
//!
//! NOTE: `NoCrypto` is a design-time placeholder, never used.
//! `CryptoFactory` trait is live (used by mless's `AheadXorFactory`).

pub mod pq;
pub mod rustls_provider;

use async_trait::async_trait;
use std::io;

/// Crypto layer interface
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait CryptoLayer: Send {
    /// Encrypt uplink data
    async fn encrypt(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>>;
    /// Decrypt downlink data
    async fn decrypt(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>>;
    /// Reset crypto state (for reconnection)
    fn reset(&mut self);
}

/// Crypto layer factory trait (defined in M0 but unused)
#[allow(dead_code)]
pub trait CryptoFactory: Send + Sync {
    fn create(&self, secret: &str) -> Box<dyn CryptoLayer>;
    fn name(&self) -> &'static str;
}

/// Pass-through with no encryption (defined in M0 but unused)
#[allow(dead_code)]
pub struct NoCrypto;

#[allow(dead_code)]
#[async_trait]
impl CryptoLayer for NoCrypto {
    async fn encrypt(&mut self, p: &[u8]) -> io::Result<Vec<u8>> {
        Ok(p.to_vec())
    }
    async fn decrypt(&mut self, c: &[u8]) -> io::Result<Vec<u8>> {
        Ok(c.to_vec())
    }
    fn reset(&mut self) {}
}
