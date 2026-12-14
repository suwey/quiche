pub mod reality;
pub mod reality_server;
pub mod seq;
pub mod ws;
pub mod xhttp;

use std::collections::HashMap;
use std::io;

use async_trait::async_trait;

// ========== Transport layer traits ==========

/// Uplink writer: writes data to the remote end
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait UplinkWriter: Send {
    async fn write(&mut self, data: &[u8]) -> io::Result<()>;
    async fn shutdown(&mut self) -> io::Result<()>;
}

/// Downlink reader: reads data from the remote end
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait DownlinkReader: Send {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// Transport session: one logical connection
///
/// Symmetric transport (WS, stream-one): uplink and downlink share one connection
/// Asymmetric transport (stream-up, packet-up): uplink and downlink are separate connections
///
/// M0 phase: definitions only, no new implementations. WsTransportSession adapts the existing WsStream.
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait TransportSession: Send {
    /// Get the uplink writer
    async fn uplink(&mut self) -> io::Result<Box<dyn UplinkWriter>>;
    /// Get the downlink reader
    async fn downlink(&mut self) -> io::Result<Box<dyn DownlinkReader>>;
    /// Close the whole session
    async fn close(&mut self) -> io::Result<()>;
    /// Transport type identifier (for logs/diagnostics)
    fn kind(&self) -> &'static str;
}

/// Transport creation context
#[derive(Clone)]
pub struct TransportContext {
    pub server: String,
    pub port: u16,
    pub tls_server: String,
    pub insecure: bool,
    pub tls_fp: bool,
    /// PQ TLS enforcement forwarded to the ws dial's create_tls_stream_async
    /// (see `outbound::common::create_tls_stream_async`): `true` fails the
    /// dial when the handshake does not negotiate a PQ key-exchange group,
    /// `false` only warns.
    pub pq_tls: bool,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub fragment: Option<crate::tlsfragment::FragmentConfig>,
    /// certificate/certificate_pin trust config (None = system-root
    /// verification only).
    pub trust: Option<std::sync::Arc<crate::certpin::TrustConfig>>,
}

/// Transport layer factory trait (defined in M0 but unused)
#[allow(dead_code)]
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait TransportFactory: Send + Sync {
    async fn create(
        &self, ctx: &TransportContext,
    ) -> Result<Box<dyn TransportSession>, TransportError>;

    fn supports_asymmetric(&self) -> bool {
        false
    }
}

/// Transport layer error (defined in M0 but unused)
#[allow(dead_code)]
#[derive(Debug)]
pub enum TransportError {
    Connect(String),
    Tls(String),
    Upgrade(String),
    Io(io::Error),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(s) => write!(f, "connect: {s}"),
            Self::Tls(s) => write!(f, "tls: {s}"),
            Self::Upgrade(s) => write!(f, "upgrade: {s}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
