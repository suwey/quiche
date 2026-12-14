//! Connection management layer interface
//!
//! Responsibilities: create, pool, and recycle transport sessions
//! M6: AsymmetricConnectionManager for stream-up/packet-up.
pub mod asymmetric;
pub mod pool;
pub mod reconnect;
use async_trait::async_trait;

use crate::transport::TransportSession;

/// Connection manager interface
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait ConnectionManager: Send + Sync {
    /// Acquire an available transport session (uplink)
    async fn acquire_uplink(
        &self,
    ) -> Result<Box<dyn TransportSession>, ConnError>;
    /// Acquire an available transport session (downlink)
    async fn acquire_downlink(
        &self,
    ) -> Result<Box<dyn TransportSession>, ConnError>;
    /// Release a transport session
    async fn release(&self, session: Box<dyn TransportSession>);
    /// Health check
    fn is_healthy(&self) -> bool;
    /// Force-close all connections
    async fn shutdown(&self);
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum ConnError {
    NoAvailable,
    CreateFailed(String),
    Closed,
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAvailable => write!(f, "no available connection"),
            Self::CreateFailed(s) => write!(f, "create failed: {s}"),
            Self::Closed => write!(f, "connection closed"),
        }
    }
}

impl std::error::Error for ConnError {}

// ---------------------------------------------------------------------------
// SingleConnectionManager - one session per acquire (no pooling)
// ---------------------------------------------------------------------------

use crate::transport::{TransportContext, TransportFactory};

/// Simple connection manager: creates a new session on each `acquire_*()`.
///
/// Used by mless over WS (backward compat) and any transport that doesn't
/// need connection pooling. Each call to `acquire_uplink()` invokes the
/// factory to create a fresh `TransportSession`.
#[allow(dead_code)]
pub struct SingleConnectionManager {
    factory: Box<dyn TransportFactory>,
    ctx: TransportContext,
}

#[allow(dead_code)]
impl SingleConnectionManager {
    pub fn new(
        factory: Box<dyn TransportFactory>, ctx: TransportContext,
    ) -> Self {
        Self { factory, ctx }
    }
}

#[async_trait]
impl ConnectionManager for SingleConnectionManager {
    async fn acquire_uplink(
        &self,
    ) -> Result<Box<dyn TransportSession>, ConnError> {
        self.factory
            .create(&self.ctx)
            .await
            .map_err(|e| ConnError::CreateFailed(e.to_string()))
    }

    async fn acquire_downlink(
        &self,
    ) -> Result<Box<dyn TransportSession>, ConnError> {
        self.acquire_uplink().await
    }

    async fn release(&self, _session: Box<dyn TransportSession>) {}

    fn is_healthy(&self) -> bool {
        true
    }

    async fn shutdown(&self) {}
}
