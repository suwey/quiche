// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! P2P signaling: exchange punch candidates through the hermes Worker.
//!
//! The punch engine (T4) needs the peer's addresses before any probing can
//! start. This module is the transport between the [`Candidate`] types of
//! [`crate::p2p::candidate`] and the hermes Cloudflare Worker signaling
//! endpoints (`deploy/hermes/src/punch.ts`):
//!
//! - `POST /punch/register` — publish our candidate set, keyed by a shared
//!   punch token (Bearer auth) and our device id. Idempotent upsert that
//!   refreshes the server-side TTL.
//! - `GET /punch/peer/<device>` — fetch the latest non-expired candidate
//!   sets of the OTHER devices registered under the same token.
//!
//! Traffic rides the same bypass-socket HTTP helpers as subscription
//! imports ([`crate::http_client`]) so signaling escapes our own TUN
//! exactly like every other egress flow (see the module docs in
//! `p2p` for the self-DDoS rationale).
//!
//! Two backends:
//!
//! - [`HermesSignal`] — the real worker client. Losses surface as errors
//!   for the engine (T4) to retry on its own schedule; nothing here loops.
//! - [`StaticSignal`] — fixed candidate list, zero network. The
//!   no-network/static mode: both sides are configured with each other's
//!   addresses and no signaling round-trip happens at all. Raw strings
//!   (DDNS hostnames allowed) resolve lazily per poll behind a cache
//!   window, so each punch epoch picks up DDNS changes.
//!
//! The wire structs ([`SignalCandidate`], [`RegisterBody`], [`PeerSet`],
//! [`PeerResponse`]) are deliberately separate from the T1 [`Candidate`] /
//! [`CandidateKind`] types: those are internal (typed `SocketAddr`, enum
//! kind) and must stay serde-free, while these carry `String` fields that
//! mirror the JSON contract. Conversion is fallible only inbound — a
//! malformed candidate from the peer is skipped with a warning, never
//! failing the whole poll.

use std::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use crate::p2p::candidate::Candidate;
use crate::p2p::candidate::CandidateKind;
use crate::p2p::candidate::resolve_candidate_strings;

/// Hard budget for one register round-trip (DNS + TCP + TLS + HTTP).
const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);
/// Hard budget for one peer poll. Polls are on the engine's retry loop, so
/// a slightly larger budget than register is acceptable here.
const POLL_TIMEOUT: Duration = Duration::from_secs(8);

/// User-Agent for signaling requests (also stable input for any front
/// rules keyed on UA).
const SIGNAL_USER_AGENT: &str = "anywhere-p2p-signal";

/// One candidate as it travels over the signaling JSON.
///
/// `kind` is one of `"v6_direct" | "v4_external" | "v4_lan" |
/// "v4_reflexive"` — see [`kind_to_wire`]/[`kind_from_wire`]. `addr` is a
/// `SocketAddr` string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalCandidate {
    pub addr: String,
    pub kind: String,
}

/// Body of `POST punch/register` (mirrors the worker's registration request body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterBody {
    pub device: String,
    pub candidates: Vec<SignalCandidate>,
    pub epoch: u64,
    /// Server default is 120s; the engine re-registers well inside that
    /// window, so `None` (use the server default) is the normal choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// One peer's registration as returned by `GET punch/peer/<device>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSet {
    pub device: String,
    pub candidates: Vec<SignalCandidate>,
    pub epoch: u64,
    pub age_secs: Option<u64>,
}

/// Response of `GET punch/peer/<device>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerResponse {
    pub peers: Vec<PeerSet>,
}

/// Signaling configuration, shared by the engine (T4) and the backends.
///
/// `stun_servers` is a pass-through for engine use (STUN discovery runs on
/// the punch socket in `candidate::reflexive_candidates`); the backends
/// here never look at it.
#[derive(Clone, Debug)]
pub struct SignalConfig {
    /// Base URL of the signaling worker, e.g. `https://hermes.example.com`.
    /// Endpoints are `<signal_url>/punch/register` and
    /// `<signal_url>/punch/peer/<device>`.
    pub signal_url: String,
    /// Shared punch token (Bearer subject on every signaling call).
    pub punch_token: String,
    /// Our device id — the registration key and the `/<device>` in peer
    /// polls. The server excludes this id from poll results.
    pub device: String,
    /// STUN servers for reflexive discovery; pass-through for engine use,
    /// not used here.
    pub stun_servers: Vec<String>,
}

/// Signaling backend: publish our candidates, learn the peer's.
///
/// Native `async fn` in trait (the repo's edition-2024 style, matching the
/// modern trait surface of `transport`/`connection`) — note this makes the
/// trait not dyn-compatible; the engine holds concrete backends or
/// generics. Futures are not `Send` by default; the engine awaits them on
/// its own task (desugar to `impl Future + Send` here if it ever needs to
/// `tokio::spawn` a generic backend).
#[allow(async_fn_in_trait)] // deliberate: native async fn per the engine's trait shape
pub trait SignalBackend: Send + Sync {
    /// Publish our candidate set (idempotent upsert, refreshes TTL).
    async fn register(
        &self, candidates: &[Candidate], epoch: u64,
    ) -> Result<(), Box<dyn std::error::Error>>;
    /// Fetch the peer device's latest candidate set. `Ok(None)` = not yet
    /// registered (or nothing fresh under the token).
    ///
    /// Returns `(peer_device, candidates, epoch)`.
    async fn poll_peer(
        &self,
    ) -> Result<Option<(String, Vec<Candidate>, u64)>, Box<dyn std::error::Error>>;
    /// Our device id (the registration key).
    fn device(&self) -> &str;
}

/// CandidateKind → wire string. Order/labels mirror the worker's kind list
/// (the worker treats `kind` as an opaque string — it stores and echoes
/// whatever label we send, so new kinds are additive).
fn kind_to_wire(kind: CandidateKind) -> &'static str {
    match kind {
        CandidateKind::V6Direct => "v6_direct",
        CandidateKind::V4External => "v4_external",
        CandidateKind::V4Lan => "v4_lan",
        CandidateKind::V4Reflexive => "v4_reflexive",
    }
}

/// Wire string → CandidateKind. Unknown labels return `None` (the caller
/// skips such candidates with a warning instead of failing the poll).
fn kind_from_wire(kind: &str) -> Option<CandidateKind> {
    match kind {
        "v6_direct" => Some(CandidateKind::V6Direct),
        "v4_external" => Some(CandidateKind::V4External),
        "v4_lan" => Some(CandidateKind::V4Lan),
        "v4_reflexive" => Some(CandidateKind::V4Reflexive),
        _ => None,
    }
}

/// Outbound conversion (never fails: `SocketAddr` always stringifies).
fn candidate_to_wire(candidate: &Candidate) -> SignalCandidate {
    SignalCandidate {
        addr: candidate.addr.to_string(),
        kind: kind_to_wire(candidate.kind).to_string(),
    }
}

impl SignalCandidate {
    /// Inbound conversion. `None` when the address or kind label cannot be
    /// parsed — callers skip those candidates with a warn log rather than
    /// failing the whole poll.
    fn to_candidate(&self) -> Option<Candidate> {
        let addr: std::net::SocketAddr = self.addr.parse().ok()?;
        let kind = kind_from_wire(&self.kind)?;
        Some(Candidate { addr, kind })
    }
}

/// Real signaling backend against the hermes Worker.
///
/// One call = one HTTP round-trip through the bypass-socket helpers; no
/// retry/backoff lives here (the engine owns the schedule).
#[derive(Clone, Debug)]
pub struct HermesSignal {
    config: SignalConfig,
}

impl HermesSignal {
    /// Build the worker client from its configuration.
    pub fn new(config: SignalConfig) -> Self {
        Self { config }
    }

    /// Bearer auth header value for every signaling call.
    fn auth_header(&self) -> String {
        format!("Bearer {}", self.config.punch_token)
    }

    /// `<signal_url>` with any trailing slash trimmed, ready to join with
    /// an endpoint path.
    fn base_url(&self) -> &str {
        self.config.signal_url.trim_end_matches('/')
    }
}

impl SignalBackend for HermesSignal {
    async fn register(
        &self, candidates: &[Candidate], epoch: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let body = RegisterBody {
            device: self.config.device.clone(),
            candidates: candidates.iter().map(candidate_to_wire).collect(),
            epoch,
            ttl_secs: None,
        };
        let json = serde_json::to_string(&body)
            .map_err(|e| format!("p2p signal register body encode: {e}"))?;
        let url = format!("{}/punch/register", self.base_url());
        let auth = self.auth_header();
        let headers = [("Authorization", auth.as_str())];
        let request = crate::http_client::http_post_json(
            &url,
            SIGNAL_USER_AGENT,
            &headers,
            &json,
        );
        let _resp = tokio::time::timeout(REGISTER_TIMEOUT, request)
            .await
            .map_err(|_| {
                format!("p2p signal register timeout ({REGISTER_TIMEOUT:?})")
            })??;
        // http_post_json already fails on non-2xx; the worker's
        // `{"ok":true,"registered":true}` body carries nothing extra we
        // need, so 2xx is treated as success.
        Ok(())
    }

    async fn poll_peer(
        &self,
    ) -> Result<Option<(String, Vec<Candidate>, u64)>, Box<dyn std::error::Error>>
    {
        let url = format!(
            "{}/punch/peer/{}",
            self.base_url(),
            urlencoding::encode(&self.config.device),
        );
        let auth = self.auth_header();
        let headers = [("Authorization", auth.as_str())];
        let request = crate::http_client::http_get_with_extra_headers(
            &url,
            SIGNAL_USER_AGENT,
            &headers,
        );
        let resp = tokio::time::timeout(POLL_TIMEOUT, request).await.map_err(
            |_| format!("p2p signal poll timeout ({POLL_TIMEOUT:?})"),
        )??;
        let parsed: PeerResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("p2p signal peer response parse: {e}"))?;
        // The worker returns every other device under the token; the punch
        // engine is two-party, so take the freshest (lowest age, stable
        // tie-break on device id).
        let Some(best) = parsed
            .peers
            .into_iter()
            .min_by_key(|p| (p.age_secs.unwrap_or(u64::MAX), p.device.clone()))
        else {
            return Ok(None);
        };
        let candidates: Vec<Candidate> = best
            .candidates
            .iter()
            .filter_map(|wire| match wire.to_candidate() {
                Some(candidate) => Some(candidate),
                None => {
                    log::warn!(
                        "p2p: skipping unparsable signal candidate \
                         kind={} addr={}",
                        wire.kind,
                        wire.addr
                    );
                    None
                },
            })
            .collect();
        Ok(Some((best.device, candidates, best.epoch)))
    }

    fn device(&self) -> &str {
        &self.config.device
    }
}

/// Static-candidate backend: no hermes Worker, no signaling round-trips.
///
/// Both peers are provisioned with each other's addresses out of band;
/// `register` is a no-op and `poll_peer` reports the configured list. The
/// list is stored RAW (strings, DDNS hostnames allowed) and resolved
/// lazily inside `poll_peer` behind a [`STATIC_RESOLVE_CACHE`] window:
/// the engine's 1 s poll loop never hammers the resolver, while a
/// re-punch epoch still picks up a DDNS change within a minute.
///
/// Zero-network construction contract: [`StaticSignal::new`] performs no
/// resolution and no I/O — it is cheap and async-safe to call anywhere;
/// the first `poll_peer` pays the lookup.
#[derive(Debug)]
pub struct StaticSignal {
    device: String,
    peer_device: String,
    /// Raw user-asserted candidate strings (`"host:port"`,
    /// `"[v6]:port"`; DDNS hostnames allowed).
    candidates: Vec<String>,
    /// Resolved set + the instant it was resolved (the cache baseline).
    /// tokio's Mutex because resolution awaits spawn_blocking while held,
    /// which serializes concurrent polls onto one shared lookup instead
    /// of racing duplicate DNS round-trips.
    resolved:
        tokio::sync::Mutex<Option<(tokio::time::Instant, Vec<Candidate>)>>,
}

impl Clone for StaticSignal {
    fn clone(&self) -> Self {
        // The resolve cache is per-instance (a tokio Mutex is not Clone,
        // and sharing it across clones would couple unrelated tasks):
        // clones — e.g. the phase-A signal task's copy — start cold and
        // resolve on their first poll.
        Self {
            device: self.device.clone(),
            peer_device: self.peer_device.clone(),
            candidates: self.candidates.clone(),
            resolved: tokio::sync::Mutex::new(None),
        }
    }
}

/// Cache window for the resolved static set: long enough that the 1 s
/// poll loop never hits DNS on every tick, short enough that a re-punch
/// epoch picks up a DDNS change within a minute.
const STATIC_RESOLVE_CACHE: Duration = Duration::from_secs(60);

impl StaticSignal {
    /// Raw candidate strings for `peer_device`, from our point of view as
    /// `config.device`. Performs no resolution (see the struct docs).
    pub fn new(
        config: &SignalConfig, peer_device: impl Into<String>,
        candidates: Vec<String>,
    ) -> Self {
        Self {
            device: config.device.clone(),
            peer_device: peer_device.into(),
            candidates,
            resolved: tokio::sync::Mutex::new(None),
        }
    }

    /// Resolved candidate set, refreshing the cache once its window has
    /// expired (DDNS re-resolution — see the struct docs).
    async fn resolved_candidates(&self) -> Vec<Candidate> {
        let mut cache = self.resolved.lock().await;
        if let Some((at, cands)) = cache.as_ref()
            && at.elapsed() < STATIC_RESOLVE_CACHE
        {
            return cands.clone();
        }
        let fresh = resolve_candidate_strings(&self.candidates).await;
        *cache = Some((tokio::time::Instant::now(), fresh.clone()));
        fresh
    }
}

impl SignalBackend for StaticSignal {
    async fn register(
        &self, _candidates: &[Candidate], _epoch: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    async fn poll_peer(
        &self,
    ) -> Result<Option<(String, Vec<Candidate>, u64)>, Box<dyn std::error::Error>>
    {
        let candidates = self.resolved_candidates().await;
        Ok(Some((
            self.peer_device.clone(),
            candidates,
            // Static candidates have no signaling round to carry an epoch.
            0,
        )))
    }

    fn device(&self) -> &str {
        &self.device
    }
}

/// Concrete signal-backend dispatch for the punch engine.
///
/// [`SignalBackend`] uses native `async fn` in trait and is therefore not
/// dyn-compatible, while the engine (`p2p::engine`) is deliberately
/// non-generic over its backend so the session layer (T5) can hold the
/// engine behind an `Arc` and move it across tasks without generics
/// leaking into every caller. An enum over the two known backends is the
/// zero-overhead answer: construction is exhaustive, dispatch is a `match`,
/// and a third backend (if one ever appears) is one variant away.
#[derive(Clone, Debug)]
pub enum AnySignal {
    /// The real hermes Worker client.
    Hermes(HermesSignal),
    /// Fixed candidate list, no network (tests / pre-provisioned peers).
    Static(StaticSignal),
}

impl AnySignal {
    /// Build the hermes backend from its configuration.
    pub fn hermes(config: SignalConfig) -> Self {
        Self::Hermes(HermesSignal::new(config))
    }

    /// Build the static backend: raw candidate strings (DDNS hostnames
    /// allowed) for `peer_device` — resolved lazily on poll, see
    /// [`StaticSignal`].
    pub fn static_(
        config: &SignalConfig, peer_device: impl Into<String>,
        candidates: Vec<String>,
    ) -> Self {
        Self::Static(StaticSignal::new(config, peer_device, candidates))
    }

    /// Publish our candidate set (idempotent upsert, refreshes TTL).
    pub async fn register(
        &self, candidates: &[Candidate], epoch: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            Self::Hermes(inner) => inner.register(candidates, epoch).await,
            Self::Static(inner) => inner.register(candidates, epoch).await,
        }
    }

    /// Fetch the peer device's latest candidate set (see
    /// [`SignalBackend::poll_peer`] for the contract).
    pub async fn poll_peer(
        &self,
    ) -> Result<Option<(String, Vec<Candidate>, u64)>, Box<dyn std::error::Error>>
    {
        match self {
            Self::Hermes(inner) => inner.poll_peer().await,
            Self::Static(inner) => inner.poll_peer().await,
        }
    }

    /// Our device id (the registration key).
    pub fn device(&self) -> &str {
        match self {
            Self::Hermes(inner) => inner.device(),
            Self::Static(inner) => inner.device(),
        }
    }
}

impl SignalBackend for AnySignal {
    async fn register(
        &self, candidates: &[Candidate], epoch: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        AnySignal::register(self, candidates, epoch).await
    }

    async fn poll_peer(
        &self,
    ) -> Result<Option<(String, Vec<Candidate>, u64)>, Box<dyn std::error::Error>>
    {
        AnySignal::poll_peer(self).await
    }

    fn device(&self) -> &str {
        AnySignal::device(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    /// Captured requests shared between the mock task and the test body.
    type ArcMock = Arc<Mutex<Vec<MockRequest>>>;

    /// One captured HTTP request (mock server side).
    #[derive(Debug)]
    struct MockRequest {
        method: String,
        path: String,
        authorization: Option<String>,
        content_type: Option<String>,
        body: String,
    }

    /// Spawn a minimal handcrafted HTTP/1.1 mock: answers every request on
    /// every connection with `status` + JSON `body` and records the
    /// requests. No new dependencies — tokio's TcpListener plus string
    /// framing, in the spirit of stun.rs's loopback fake server.
    async fn spawn_mock(
        status: &'static str, body: String,
    ) -> (SocketAddr, ArcMock) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().unwrap();
        let captured: ArcMock = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let request = match read_http_request(&mut stream).await {
                    Ok(r) => r,
                    Err(_) => break,
                };
                sink.lock().unwrap().push(request);
                if write_http_response(&mut stream, status, &body)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        (addr, captured)
    }

    /// Read one HTTP/1.1 request (head + content-length body).
    async fn read_http_request(
        stream: &mut TcpStream,
    ) -> std::io::Result<MockRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let head_end = loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::other(
                    "connection closed before head end",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_head_end(&buf) {
                break pos + 4;
            }
            if buf.len() > 64 * 1024 {
                return Err(std::io::Error::other("request head too large"));
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("").to_string();
        let mut authorization = None;
        let mut content_type = None;
        let mut content_length = 0usize;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "authorization" => {
                        authorization = Some(value.trim().to_string())
                    },
                    "content-type" => {
                        content_type = Some(value.trim().to_string())
                    },
                    "content-length" => {
                        content_length = value.trim().parse().unwrap_or(0)
                    },
                    _ => {},
                }
            }
        }
        let mut body = buf[head_end..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length.min(body.len()));
        Ok(MockRequest {
            method,
            path,
            authorization,
            content_type,
            body: String::from_utf8_lossy(&body).to_string(),
        })
    }

    fn find_head_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n")
    }

    async fn write_http_response(
        stream: &mut TcpStream, status: &str, body: &str,
    ) -> std::io::Result<()> {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    }

    fn hermes_at(addr: SocketAddr) -> HermesSignal {
        HermesSignal::new(SignalConfig {
            signal_url: format!("http://{addr}"),
            punch_token: "tok-123".to_string(),
            device: "phone".to_string(),
            // Pass-through field: signaling never reads it.
            stun_servers: vec!["stun:stun.example.net:3478".to_string()],
        })
    }

    #[tokio::test]
    async fn hermes_register_posts_bearer_and_body_shape() {
        let (addr, captured) =
            spawn_mock("200 OK", r#"{"ok":true,"registered":true}"#.to_string())
                .await;
        let signal = hermes_at(addr);
        let candidates = vec![
            Candidate {
                addr: "192.168.1.20:4242".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            },
            Candidate {
                addr: "[2001:db8::7]:4242".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
        ];
        signal
            .register(&candidates, 42)
            .await
            .expect("register against the mock must succeed");

        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 1, "one HTTP round-trip");
        let request = &requests[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/punch/register");
        assert_eq!(request.authorization.as_deref(), Some("Bearer tok-123"));
        assert_eq!(request.content_type.as_deref(), Some("application/json"));

        // The body must decode back into the wire struct with our fields.
        let body: RegisterBody =
            serde_json::from_str(&request.body).expect("body is a RegisterBody");
        assert_eq!(body.device, "phone");
        assert_eq!(body.epoch, 42);
        assert_eq!(body.candidates.len(), 2);
        assert_eq!(body.candidates[0].addr, "192.168.1.20:4242");
        assert_eq!(body.candidates[0].kind, "v4_lan");
        assert_eq!(body.candidates[1].kind, "v6_direct");
    }

    #[tokio::test]
    async fn hermes_register_non_200_is_error() {
        let (addr, _captured) = spawn_mock(
            "403 Forbidden",
            r#"{"ok":false,"error":"punch token invalid"}"#.to_string(),
        )
        .await;
        let signal = hermes_at(addr);
        let err = signal
            .register(&[], 1)
            .await
            .expect_err("non-2xx must surface as an error for the engine");
        assert!(err.to_string().contains("403"), "{err}");
    }

    #[tokio::test]
    async fn hermes_poll_peer_parses_peers_and_kinds() {
        let body = serde_json::json!({
            "peers": [{
                "device": "hub",
                "candidates": [
                    { "addr": "192.168.1.10:4242", "kind": "v4_lan" },
                    { "addr": "[240e:1::2]:4242", "kind": "v6_direct" },
                    { "addr": "203.0.113.9:1111", "kind": "v4_reflexive" },
                    { "addr": "203.0.113.7:4433", "kind": "v4_external" },
                    // Malformed entries are skipped, never fail the poll.
                    { "addr": "not-an-addr", "kind": "v4_lan" },
                    { "addr": "10.0.0.5:1", "kind": "mystery" }
                ],
                "epoch": 7,
                "age_secs": 3
            }]
        })
        .to_string();
        let (addr, captured) = spawn_mock("200 OK", body).await;
        let signal = hermes_at(addr);

        let (peer_device, candidates, epoch) = signal
            .poll_peer()
            .await
            .expect("poll against the mock must succeed")
            .expect("one peer registered");
        assert_eq!(peer_device, "hub");
        assert_eq!(epoch, 7);
        assert_eq!(candidates.len(), 4, "bad addr/kind entries are dropped");

        assert!(
            candidates
                .iter()
                .any(|c| c.addr.to_string() == "192.168.1.10:4242"
                    && c.kind == CandidateKind::V4Lan)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.addr.to_string() == "203.0.113.7:4433"
                    && c.kind == CandidateKind::V4External)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.addr.to_string() == "[240e:1::2]:4242"
                    && c.kind == CandidateKind::V6Direct)
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.addr.to_string() == "203.0.113.9:1111"
                    && c.kind == CandidateKind::V4Reflexive)
        );

        let requests = captured.lock().unwrap();
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/punch/peer/phone");
        assert_eq!(requests[0].authorization.as_deref(), Some("Bearer tok-123"));
    }

    #[tokio::test]
    async fn hermes_poll_peer_empty_peers_is_none() {
        let (addr, _captured) =
            spawn_mock("200 OK", r#"{"peers":[]}"#.to_string()).await;
        let signal = hermes_at(addr);
        let out = signal.poll_peer().await.expect("poll must succeed");
        assert!(
            out.is_none(),
            "empty peers array means 'not yet registered'"
        );
    }

    #[tokio::test]
    async fn hermes_poll_peer_non_200_is_error() {
        let (addr, _captured) =
            spawn_mock("500 Internal Server Error", "{}".to_string()).await;
        let signal = hermes_at(addr);
        let err = signal
            .poll_peer()
            .await
            .expect_err("non-2xx poll must surface as an error");
        assert!(err.to_string().contains("500"), "{err}");
    }

    #[tokio::test]
    async fn static_signal_round_trip() {
        let config = SignalConfig {
            signal_url: "http://unused.invalid".to_string(),
            punch_token: "unused".to_string(),
            device: "phone".to_string(),
            stun_servers: Vec::new(),
        };
        // Literal strings — resolution is DNS-free for these.
        let strings = vec![
            "10.0.0.2:4242".to_string(),
            "[2001:db8::9]:4242".to_string(),
        ];
        let candidates = vec![
            Candidate {
                addr: "[2001:db8::9]:4242".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
            Candidate {
                addr: "10.0.0.2:4242".parse().unwrap(),
                kind: CandidateKind::V4External,
            },
        ];
        let signal = StaticSignal::new(&config, "hub", strings);

        // Zero network: register is a no-op that always succeeds.
        signal
            .register(&candidates, 99)
            .await
            .expect("static register is a no-op");
        let (peer_device, polled, epoch) = signal
            .poll_peer()
            .await
            .expect("static poll never fails")
            .expect("static poll always has the fixed set");
        assert_eq!(peer_device, "hub");
        assert_eq!(
            polled, candidates,
            "raw strings resolve to the fixed candidate set (rank-sorted)"
        );
        assert_eq!(epoch, 0);
        assert_eq!(signal.device(), "phone");
    }

    #[tokio::test]
    async fn static_signal_resolves_lazily_and_caches() {
        // Construction contract: new() must not resolve (zero-network,
        // async-safe); the first poll pays the lookup, the second poll
        // inside the cache window reuses it.
        let config = SignalConfig {
            signal_url: "http://unused.invalid".to_string(),
            punch_token: "unused".to_string(),
            device: "phone".to_string(),
            stun_servers: Vec::new(),
        };
        let signal = StaticSignal::new(
            &config,
            "hub",
            vec!["localhost:4433".to_string()],
        );
        assert!(
            signal.resolved.lock().await.is_none(),
            "new() must not resolve synchronously"
        );

        let (_, first, _) = signal
            .poll_peer()
            .await
            .expect("static poll never fails")
            .expect("fixed set");
        assert!(
            first
                .iter()
                .any(|c| c.addr.ip().is_loopback() && c.addr.port() == 4433),
            "first poll resolves 'localhost' to a loopback candidate: {first:?}"
        );

        let at1 = signal.resolved.lock().await.as_ref().unwrap().0;
        let (_, second, _) = signal
            .poll_peer()
            .await
            .expect("static poll never fails")
            .expect("fixed set");
        assert_eq!(first, second, "cached set is stable across polls");
        let at2 = signal.resolved.lock().await.as_ref().unwrap().0;
        assert_eq!(
            at1, at2,
            "second poll within the cache window must not re-resolve"
        );
    }

    #[tokio::test]
    async fn any_signal_dispatches_to_inner_backend() {
        let config = SignalConfig {
            signal_url: "http://unused.invalid".to_string(),
            punch_token: "unused".to_string(),
            device: "phone".to_string(),
            stun_servers: Vec::new(),
        };
        let candidates = vec![Candidate {
            addr: "10.0.0.2:4242".parse().unwrap(),
            kind: CandidateKind::V4External,
        }];

        // Construction + inherent delegation (raw string, no DNS).
        let signal =
            AnySignal::static_(&config, "hub", vec!["10.0.0.2:4242".to_string()]);
        assert_eq!(signal.device(), "phone");
        signal
            .register(&candidates, 7)
            .await
            .expect("static register is a no-op");
        let (peer, polled, epoch) =
            signal.poll_peer().await.expect("static poll").expect("fixed set");
        assert_eq!(peer, "hub");
        assert_eq!(polled, candidates);
        assert_eq!(epoch, 0);

        // The enum also satisfies the backend trait (T5 may take it
        // generically), delegating to the same behavior.
        fn takes_backend(backend: &impl SignalBackend) -> &str {
            backend.device()
        }
        assert_eq!(takes_backend(&signal), "phone");

        // Hermes construction from a bare config.
        assert!(matches!(
            AnySignal::hermes(config),
            AnySignal::Hermes(_)
        ));
    }

    #[test]
    fn kind_wire_mapping_round_trip() {
        for kind in [
            CandidateKind::V6Direct,
            CandidateKind::V4External,
            CandidateKind::V4Lan,
            CandidateKind::V4Reflexive,
        ] {
            assert_eq!(kind_from_wire(kind_to_wire(kind)), Some(kind));
        }
        assert_eq!(kind_from_wire("v6_direct"), Some(CandidateKind::V6Direct));
        assert_eq!(
            kind_from_wire("v4_external"),
            Some(CandidateKind::V4External)
        );
        assert_eq!(kind_to_wire(CandidateKind::V4External), "v4_external");
        assert_eq!(kind_from_wire(""), None);
        assert_eq!(kind_from_wire("V4_LAN"), None, "labels are lowercase-only");
        assert_eq!(kind_from_wire("udp"), None);
    }

    #[test]
    fn candidate_wire_conversion_round_trip() {
        let candidate = Candidate {
            addr: "[2001:db8::7]:4242".parse().unwrap(),
            kind: CandidateKind::V6Direct,
        };
        let wire = candidate_to_wire(&candidate);
        assert_eq!(wire.addr, "[2001:db8::7]:4242");
        assert_eq!(wire.kind, "v6_direct");
        assert_eq!(wire.to_candidate(), Some(candidate));

        // Unparsable wire entries map to None (caller skips with a warn).
        assert_eq!(
            SignalCandidate {
                addr: "x".into(),
                kind: "v4_lan".into()
            }
            .to_candidate(),
            None
        );
        assert_eq!(
            SignalCandidate {
                addr: "10.0.0.5:1".into(),
                kind: "bogus".into(),
            }
            .to_candidate(),
            None
        );
    }

    #[test]
    fn signal_config_json_contract() {
        // The wire contract the worker parses: snake_case keys, kind labels.
        let body = RegisterBody {
            device: "phone".to_string(),
            candidates: vec![SignalCandidate {
                addr: "10.0.0.2:4242".to_string(),
                kind: "v4_lan".to_string(),
            }],
            epoch: 5,
            ttl_secs: None,
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["device"], "phone");
        assert_eq!(json["epoch"], 5);
        assert_eq!(json["candidates"][0]["kind"], "v4_lan");
        assert!(json.get("ttl_secs").is_none(), "None ttl is omitted");
        let peers: PeerResponse =
            serde_json::from_value(serde_json::json!({ "peers": [{
                "device": "hub", "candidates": [], "epoch": 1, "age_secs": 4
            }] }))
            .unwrap();
        assert_eq!(peers.peers[0].age_secs, Some(4));
    }
}
