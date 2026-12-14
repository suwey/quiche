// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Shadowsocks 2022 (AEAD-2022) inbound server.
//!
//! Only SS2022 cipher methods are supported (sharing the crypto primitives with the
//! [`crate::outbound::shadowsocks`] outbound):
//! - 2022-blake3-aes-128-gcm
//! - 2022-blake3-aes-256-gcm
//! - 2022-blake3-chacha20-poly1305
//!
//! Protocol details align with the `sing-shadowsocks` `shadowaead_2022` server used by sing-box
//! (`service.go` / `service_multi.go` / `protocol.go`):
//!
//! - **TCP**: read the salt (60s replay filter) + the encrypted fixed-length request header
//!   (type=0 / timestamp / variable header length), then decrypt the variable header
//!   (SOCKS address + padding + early data), then relay bidirectionally in shadowio chunks
//!   (`2B length || payload`, each AEAD). The response is emitted lazily on the first `write`:
//!   `salt || enc(type=1 + timestamp + request-salt echo + first-chunk length) || enc(payload chunk)`.
//! - **UDP**: the AES method uses `ECB(sessionId||packetId) || AEAD(type/timestamp/…)`,
//!   the chacha method uses `nonce24 || XChaCha(sessionId||packetId||type/…)`;
//!   sessions are keyed by source address (sliding-window replay defense, dual windows handle client
//!   sessionId rotation), and responses carry the server's own sessionId / packet number plus the client sessionId echo.
//! - **Users**: consistent with the anytls / vless inbounds, read from the top-level `[[users]]`.
//!   Each user's `password` has the same shape as the outbound password — colon-separated
//!   multi-segment base64 PSK (one segment = single user; with multiple segments the last derives the
//!   session key and the preceding ones form the EIH identity chain; the client fills in the same string). The
//!   server tries each user entry (validating the EIH chain + decrypting the fixed header) to identify the user.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use async_trait::async_trait;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::aead::Nonce;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::config::InboundConfig;
use crate::inbound::Destination;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;
use crate::outbound::shadowsocks::cipher::AesEcb;
use crate::outbound::shadowsocks::cipher::CipherMethod;
use crate::outbound::shadowsocks::cipher::identity_subkey;
use crate::outbound::shadowsocks::cipher::MethodKind;
use crate::outbound::shadowsocks::cipher::SsAead;
use crate::outbound::shadowsocks::cipher::HEADER_TYPE_CLIENT;
use crate::outbound::shadowsocks::cipher::HEADER_TYPE_SERVER;
use crate::outbound::shadowsocks::cipher::MAX_PACKET_SIZE;
use crate::outbound::shadowsocks::cipher::NONCE_SIZE;
use crate::outbound::shadowsocks::cipher::OVERHEAD;
use crate::outbound::shadowsocks::cipher::PACKET_NONCE_SIZE;
use crate::outbound::shadowsocks::cipher::REQUEST_HEADER_FIXED_CHUNK_LENGTH;
use crate::outbound::shadowsocks::cipher::TIMESTAMP_TOLERANCE_SECS;
use crate::outbound::shadowsocks::cipher::psk_identity_hash;
use crate::outbound::shadowsocks::cipher::increase_nonce;
use crate::outbound::shadowsocks::cipher::session_subkey;
use crate::outbound::shadowsocks::packet::SlidingWindow;
use crate::outbound::shadowsocks::packet::compute_padding_len;
use crate::outbound::shadowsocks::socks::deserialize_socks_addr;
use crate::outbound::shadowsocks::socks::serialize_socks_addr;

/// sing `PacketMinimalHeaderSize`: cheap lower-bound precheck for UDP packet length (integrity is
/// ultimately guaranteed by the AEAD check).
const PACKET_MINIMAL_HEADER_SIZE: usize = 30;

/// TCP salt replay filter window (mirrors sing `replay.NewSimple(60s)`).
const REPLAY_TIMEOUT: Duration = Duration::from_secs(60);

/// UDP session idle scan interval and threshold. The runner side closes forwarding after ~2min idle,
/// session entries are kept a bit longer to maintain the replay window.
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const UDP_IDLE_AFTER: Duration = Duration::from_secs(300);

/// Packet queue capacity per UDP session; packets are dropped when full (UDP semantics).
const UDP_QUEUE_CAPACITY: usize = 64;

// ─── helpers ────────────────────────────────────────────────────────────────

/// Fill random bytes with the system CSPRNG (same convention as the outbound: panic on failure).
fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("getrandom: system CSPRNG failed");
}

/// Current Unix timestamp (seconds).
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_secs()
}

fn bad_request(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Validate the request/response timestamp skew (±30s, sing `ErrBadTimestamp`).
fn check_timestamp(epoch: u64) -> io::Result<()> {
    let diff = (now_secs() as i64 - epoch as i64).abs();
    if diff > TIMESTAMP_TOLERANCE_SECS {
        return Err(bad_request(format!(
            "bad timestamp: received {epoch}, diff {diff}s"
        )));
    }
    Ok(())
}

// ─── ReplayFilter ───────────────────────────────────────────────────────────

/// TCP request salt replay filter, mirroring sing `replay.SimpleFilter`:
/// salts seen within the window are rejected; expired entries are cleaned up periodically.
struct ReplayFilter {
    pool: HashMap<Vec<u8>, Instant>,
    last_clean: Instant,
}

impl ReplayFilter {
    fn new() -> Self {
        Self {
            pool: HashMap::new(),
            last_clean: Instant::now(),
        }
    }

    /// `true` = first occurrence within the window (recorded and allowed).
    fn check_at(&mut self, salt: &[u8], now: Instant) -> bool {
        if now.duration_since(self.last_clean) > REPLAY_TIMEOUT {
            self.pool
                .retain(|_, added| now.duration_since(*added) <= REPLAY_TIMEOUT);
            self.last_clean = now;
        }
        let seen = matches!(self.pool.get(salt), Some(added) if
            now.duration_since(*added) <= REPLAY_TIMEOUT);
        if !seen {
            self.pool.insert(salt.to_vec(), now);
        }
        !seen
    }

    fn check(&mut self, salt: &[u8]) -> bool {
        self.check_at(salt, Instant::now())
    }
}

// ─── SsService ──────────────────────────────────────────────────────────────

/// User entry: password has the same shape as the outbound (colon-separated multi-segment base64 PSK).
/// The last segment derives the session key; preceding segments form the EIH identity chain (AES method only;
/// the client writes one EIH block per extra segment).
struct SsUser {
    psks: Vec<Vec<u8>>,
}

impl SsUser {
    /// Total byte count of EIH blocks in this user's request header ((segment count - 1) * 16).
    fn eih_len(&self) -> usize {
        16 * (self.psks.len() - 1)
    }

    /// Try to identify the TCP request header with this user.
    ///
    /// `rest` is everything after the salt: `[EIH blocks...] || enc(fixed header 11B)`. For multiple
    /// segments, validate the EIH chain block by block (block_i = AES(ik(psk_i, salt), blake3(psk_{i+1})[:16])),
    /// then decrypt the fixed header with the session AEAD derived from the last segment. On a hit, return
    /// `(session PSK, read AEAD, fixed header plaintext)`.
    fn try_handshake(
        &self, kind: MethodKind, ksl: usize, salt: &[u8], rest: &[u8],
    ) -> Option<(Vec<u8>, SsAead, Vec<u8>)> {
        let eih_len = self.eih_len();
        if rest.len() < eih_len + REQUEST_HEADER_FIXED_CHUNK_LENGTH + OVERHEAD {
            return None;
        }
        for i in 0..self.psks.len() - 1 {
            let subkey = identity_subkey(&self.psks[i], salt, ksl);
            let mut block = rest[i * 16..(i + 1) * 16].try_into().ok()?;
            AesEcb::new(&subkey).decrypt_block(&mut block);
            if block != psk_identity_hash(&self.psks[i + 1]) {
                return None;
            }
        }
        let session_psk = self.psks.last()?.clone();
        let key = session_subkey(&session_psk, salt, ksl);
        let aead = SsAead::new(kind, &key).ok()?;
        let fixed = aead
            .open(&[0u8; NONCE_SIZE], &rest[eih_len..eih_len + REQUEST_HEADER_FIXED_CHUNK_LENGTH + OVERHEAD])
            .ok()?;
        Some((session_psk, aead, fixed))
    }

    /// Try to identify an AES UDP request packet with this user. On a hit, return
    /// `(session PSK, sessionId, packetId, request body plaintext)`.
    ///
    /// The anywhere outbound's multi-segment UDP packets write no EIH block (header ECB uses the first
    /// segment, body AEAD uses the last, body starts at offset 16); sing clients write an EIH block after
    /// the header. Both layouts are accepted: try offset 16 first, and if that fails and EIH segments exist,
    /// validate the EIH chain then try offset 16 + eih_len.
    fn try_udp_packet_aes(
        &self, kind: MethodKind, ksl: usize, packet: &[u8],
    ) -> Option<(Vec<u8>, u64, u64, Vec<u8>)> {
        let eih_len = self.eih_len();
        // header (16) + AEAD tag lower bound.
        if packet.len() < 16 + OVERHEAD {
            return None;
        }
        // header: sessionId(8) || packetId(8), AES-ECB encrypted (key = first PSK segment).
        let mut hdr = [0u8; 16];
        hdr.copy_from_slice(&packet[..16]);
        AesEcb::new(&self.psks[0]).decrypt_block(&mut hdr);

        let session_psk = self.psks.last()?;
        let key = session_subkey(session_psk, &hdr[0..8], ksl);
        let aead = SsAead::new(kind, &key).ok()?;

        // anywhere layout: no EIH, body starts at offset 16.
        if let Ok(body) = aead.open(&hdr[4..16], &packet[16..]) {
            return Some((
                session_psk.clone(),
                u64::from_be_bytes(hdr[0..8].try_into().ok()?),
                u64::from_be_bytes(hdr[8..16].try_into().ok()?),
                body,
            ));
        }

        // sing layout: EIH chain block_i = AES(psk_i, blake3(psk_{i+1})[:16] ^ raw header),
        // body starts at offset 16 + eih_len.
        if eih_len > 0
            && packet.len() >= 16 + eih_len + OVERHEAD
            && (0..self.psks.len() - 1).all(|i| {
                let Ok(mut block) =
                    packet[16 + i * 16..32 + i * 16].try_into()
                else {
                    return false;
                };
                AesEcb::new(&self.psks[i]).decrypt_block(&mut block);
                for (b, h) in block.iter_mut().zip(hdr.iter()) {
                    *b ^= h;
                }
                block == psk_identity_hash(&self.psks[i + 1])
            })
            && let Ok(body) = aead.open(&hdr[4..16], &packet[16 + eih_len..]) {
                return Some((
                    session_psk.clone(),
                    u64::from_be_bytes(hdr[0..8].try_into().ok()?),
                    u64::from_be_bytes(hdr[8..16].try_into().ok()?),
                    body,
                ));
            }
        None
    }
}

/// Shared server state for SS2022 (used by both TCP and UDP).
struct SsService {
    kind: MethodKind,
    ksl: usize,
    /// User list (from the top-level `[[users]]`, passwords have the same shape as the outbound).
    users: Vec<SsUser>,
    replay: StdMutex<ReplayFilter>,
}

impl SsService {
    /// Parse the method + user password list (from the top-level `[[users]]`).
    /// Each password is parsed with the outbound's [`CipherMethod::new`] (same-format input:
    /// colon-separated multi-segment PSK; chacha supports only a single segment).
    fn from_parts(
        method: &str, user_passwords: &[impl AsRef<str>],
    ) -> Result<Self, String> {
        if user_passwords.is_empty() {
            return Err("shadowsocks inbound: no user passwords".to_string());
        }
        let kind = MethodKind::from_name(method)
            .map_err(|e| format!("shadowsocks inbound: {e}"))?;
        let ksl = kind.key_salt_length();
        let users = user_passwords
            .iter()
            .enumerate()
            .map(|(i, pw)| {
                let parsed = CipherMethod::new(method, pw.as_ref())
                    .map_err(|e| {
                        format!("shadowsocks inbound: user #{i}: {e}")
                    })?;
                Ok(SsUser { psks: parsed.psk_list() })
            })
            .collect::<Result<Vec<_>, String>>()?;

        Ok(Self {
            kind,
            ksl,
            users,
            replay: StdMutex::new(ReplayFilter::new()),
        })
    }

    /// TCP salt replay check (`true` = first occurrence, allowed).
    fn check_salt(&self, salt: &[u8]) -> bool {
        self.replay.lock().expect("replay filter lock").check(salt)
    }
}

// ─── ShadowsocksInbound ─────────────────────────────────────────────────────

/// Server-side Shadowsocks 2022 inbound: one listen address serves both TCP and UDP.
pub struct ShadowsocksInbound {
    conn_rx: mpsc::Receiver<InboundConn>,
}

impl ShadowsocksInbound {
    /// Create an inbound from the config: `listen` / `method`, user PSKs from the top-level
    /// `[[users]]` (`passwords`, same as other inbounds — each user's password is their base64 PSK,
    /// and the client password is just a single PSK). User passwords not in PSK shape are skipped
    /// (vless convention); if not a single usable PSK remains, do not start.
    /// The TCP listener and UDP session dispatch each run as background tasks; `None` means config unusable.
    pub fn from_config(
        config: &InboundConfig, passwords: Vec<String>,
    ) -> Option<Self> {
        let listen = config.listen.clone()?;
        let method = config.method.as_deref()?;

        if let Err(e) = MethodKind::from_name(method) {
            log::error!("shadowsocks inbound: {e}");
            return None;
        }
        let user_passwords: Vec<String> = passwords
            .into_iter()
            .filter_map(|pw| {
                match CipherMethod::new(method, &pw) {
                    Ok(_) => Some(pw),
                    Err(e) => {
                        log::debug!(
                            "shadowsocks inbound: [[users]] password is not \
                             usable ({e}), skipping"
                        );
                        None
                    },
                }
            })
            .collect();
        if user_passwords.is_empty() {
            log::error!(
                "shadowsocks inbound: no [[users]] password parses as PSK(s)"
            );
            return None;
        }

        let service = match SsService::from_parts(method, &user_passwords) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::error!("{e}");
                return None;
            },
        };

        let (conn_tx, conn_rx) = mpsc::channel(256);

        let tcp_service = service.clone();
        let tcp_tx = conn_tx.clone();
        let tcp_listen = listen.clone();
        tokio::spawn(async move {
            run_tcp_listener(tcp_listen, tcp_service, tcp_tx).await;
        });

        tokio::spawn(async move {
            run_udp_dispatcher(listen, service, conn_tx).await;
        });

        Some(Self { conn_rx })
    }
}

#[async_trait]
impl Inbound for ShadowsocksInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}

// ─── TCP ────────────────────────────────────────────────────────────────────

async fn run_tcp_listener(
    listen: String, service: Arc<SsService>, conn_tx: mpsc::Sender<InboundConn>,
) {
    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("shadowsocks inbound: failed to bind tcp {listen}: {e}");
            return;
        },
    };
    log::info!("shadowsocks inbound (tcp) listening on {listen}");

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("shadowsocks inbound: tcp accept error: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            },
        };
        let service = service.clone();
        let tx = conn_tx.clone();
        tokio::spawn(async move {
            handle_tcp_conn(tcp, peer, service, tx).await;
        });
    }
}

async fn handle_tcp_conn(
    tcp: TcpStream, peer: SocketAddr, service: Arc<SsService>,
    conn_tx: mpsc::Sender<InboundConn>,
) {
    match SsServerStream::accept(tcp, &service).await {
        Ok((stream, destination)) => {
            log::info!(
                "shadowsocks inbound: tcp connect to {destination} from {peer}"
            );
            let conn = InboundConn::Tcp {
                destination,
                stream: Box::new(stream),
                source: peer,
                type_: "shadowsocks".to_string(),
                sniff: false,
            };
            if conn_tx.send(conn).await.is_err() {
                log::debug!("shadowsocks inbound: runner gone, dropping tcp conn");
            }
        },
        Err(e) => {
            log::debug!(
                "shadowsocks inbound: tcp handshake from {peer} failed: {e}"
            );
        },
    }
}

/// Response-direction state (established on the first `write`).
struct WriteState {
    aead: SsAead,
    nonce: [u8; NONCE_SIZE],
}

/// Server-side SS2022 TCP stream. The request header is decrypted in [`SsServerStream::accept`],
/// then relayed bidirectionally in shadowio chunks (the relay loop is driven by `select!`, so read/write
/// are never called concurrently).
struct SsServerStream {
    conn: TcpStream,
    kind: MethodKind,
    /// PSK used for this session's key derivation (single user = server PSK; multi-user = matched user PSK).
    session_psk: Vec<u8>,
    /// Client request salt, echoed verbatim in the response header.
    request_salt: Vec<u8>,
    // ── read (client -> server) ──
    read_aead: SsAead,
    read_nonce: [u8; NONCE_SIZE],
    /// Decrypted but unconsumed payload (including early data from the variable request header).
    read_buf: Vec<u8>,
    read_buf_pos: usize,
    // ── write (server -> client) ──
    write_state: Option<WriteState>,
}

impl SsServerStream {
    /// Request-header handshake: read the salt (replay filter) -> fixed request header (nonce 0) ->
    /// variable header (nonce 1, containing target address / padding / early data).
    /// Returns the ready stream and the target address.
    async fn accept(
        mut conn: TcpStream, svc: &SsService,
    ) -> io::Result<(Self, Destination)> {
        let ksl = svc.ksl;
        // First read the minimal header: salt + encrypted fixed header (11B plaintext + tag). For
        // multi-segment users an EIH block sits between them — if identification fails and a longer
        // entry exists, read more in 16-byte steps and retry (a hit consumes the whole buffer, no give-back).
        let mut header = vec![0u8; ksl + REQUEST_HEADER_FIXED_CHUNK_LENGTH + OVERHEAD];
        conn.read_exact(&mut header).await?;

        let salt = header[..ksl].to_vec();
        if !svc.check_salt(&salt) {
            return Err(bad_request("salt not unique"));
        }

        // Fixed request header (nonce 0): type(1) || timestamp(8) || varLen(2).
        // Try each user entry (EIH chain validation + fixed header decryption); a hit fixes the session
        // user, and all subsequent keys use that user's last-PSK segment.
        let (session_psk, read_aead, fixed) = loop {
            let mut min_unmet: Option<usize> = None;
            let mut matched = None;
            for user in &svc.users {
                let need =
                    ksl + user.eih_len() + REQUEST_HEADER_FIXED_CHUNK_LENGTH + OVERHEAD;
                if header.len() < need {
                    min_unmet = Some(match min_unmet {
                        Some(m) => m.min(need),
                        None => need,
                    });
                    continue;
                }
                if let Some(hit) =
                    user.try_handshake(svc.kind, ksl, &salt, &header[ksl..])
                {
                    matched = Some(hit);
                    break;
                }
            }
            match matched {
                Some(hit) => break hit,
                None => match min_unmet {
                    Some(need) => {
                        let before = header.len();
                        header.resize(need, 0);
                        conn.read_exact(&mut header[before..]).await?;
                    },
                    None => {
                        return Err(bad_request(
                            "invalid request: no user key matches",
                        ));
                    },
                },
            }
        };
        let mut read_nonce = [0u8; NONCE_SIZE];
        increase_nonce(&mut read_nonce);

        if fixed[0] != HEADER_TYPE_CLIENT {
            return Err(bad_request(format!(
                "bad header type: expected {HEADER_TYPE_CLIENT}, got {}",
                fixed[0]
            )));
        }
        let epoch = u64::from_be_bytes(fixed[1..9].try_into().expect("timestamp"));
        check_timestamp(epoch)?;
        let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;

        // Variable header (nonce 1): socksaddr || paddingLen(2) || padding || earlyData.
        let mut enc_var = vec![0u8; var_len + OVERHEAD];
        conn.read_exact(&mut enc_var).await?;
        let var = read_aead
            .open(&read_nonce, &enc_var)
            .map_err(|e| bad_request(format!("decrypt variable header: {e}")))?;
        increase_nonce(&mut read_nonce);

        let (destination, addr_len) = deserialize_socks_addr(&var)
            .map_err(|e| bad_request(format!("socks addr: {e}")))?;
        if var.len() < addr_len + 2 {
            return Err(bad_request("variable header too short for padding length"));
        }
        let padding_len =
            u16::from_be_bytes([var[addr_len], var[addr_len + 1]]) as usize;
        let after_addr = &var[addr_len + 2..];
        if after_addr.len() < padding_len {
            return Err(bad_request("bad request: damaged padding"));
        }
        let early_data = &after_addr[padding_len..];
        if padding_len == 0 && early_data.is_empty() {
            // sing `ErrNoPadding`: the variable header must carry padding or a payload.
            return Err(bad_request("bad request: missing payload or padding"));
        }

        let request_salt = salt.to_vec();
        Ok((
            Self {
                conn,
                kind: svc.kind,
                session_psk,
                request_salt,
                read_aead,
                read_nonce,
                read_buf: early_data.to_vec(),
                read_buf_pos: 0,
                write_state: None,
            },
            destination,
        ))
    }

    /// Read and decrypt one shadowio data chunk. Empty chunks are skipped (sing shadowio semantics).
    /// `None` = connection closed (EOF).
    async fn read_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let mut enc_len = [0u8; 2 + OVERHEAD];
            match self.conn.read_exact(&mut enc_len).await {
                Ok(_) => {},
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok(None);
                },
                Err(e) => return Err(e),
            }
            let len_plain = self
                .read_aead
                .open(&self.read_nonce, &enc_len)
                .map_err(|e| bad_request(format!("decrypt chunk length: {e}")))?;
            increase_nonce(&mut self.read_nonce);
            let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if len == 0 {
                continue;
            }

            let mut enc_payload = vec![0u8; len + OVERHEAD];
            match self.conn.read_exact(&mut enc_payload).await {
                Ok(_) => {},
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    return Ok(None);
                },
                Err(e) => return Err(e),
            }
            let payload = self
                .read_aead
                .open(&self.read_nonce, &enc_payload)
                .map_err(|e| bad_request(format!("decrypt chunk payload: {e}")))?;
            increase_nonce(&mut self.read_nonce);
            return Ok(Some(payload));
        }
    }

    /// First write out: response header + first payload batch.
    ///
    /// Layout: `salt || enc(type=1 + ts + request-salt echo + first-chunk length) || enc(first-chunk payload)`.
    /// First-chunk length is the smaller of the payload and the single-chunk cap; remaining payload continues as ordinary chunks.
    async fn write_response(&mut self, payload: &[u8]) -> io::Result<()> {
        let ksl = self.request_salt.len();
        let mut salt = vec![0u8; ksl];
        fill_random(&mut salt);
        let aead = SsAead::new(
            self.kind,
            &session_subkey(&self.session_psk, &salt, ksl),
        )
        .expect("session subkey length");
        let mut nonce = [0u8; NONCE_SIZE];

        let first_len = payload.len().min(MAX_PACKET_SIZE);
        let mut fixed = Vec::with_capacity(1 + 8 + ksl + 2);
        fixed.push(HEADER_TYPE_SERVER);
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&self.request_salt);
        fixed.extend_from_slice(&(first_len as u16).to_be_bytes());

        let enc_fixed = aead.seal(&nonce, &fixed);
        increase_nonce(&mut nonce);

        let mut out = Vec::with_capacity(ksl + enc_fixed.len() + first_len + OVERHEAD);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&enc_fixed);
        let enc_first = aead.seal(&nonce, &payload[..first_len]);
        increase_nonce(&mut nonce);
        out.extend_from_slice(&enc_first);
        self.conn.write_all(&out).await?;

        self.write_state = Some(WriteState { aead, nonce });
        if first_len < payload.len() {
            self.write_data_chunks(&payload[first_len..]).await?;
        }
        Ok(())
    }

    /// Write `buf` in shadowio chunks (each consumes two nonces: length chunk, payload chunk).
    async fn write_data_chunks(&mut self, mut buf: &[u8]) -> io::Result<()> {
        let state = self.write_state.as_mut().expect("write state");
        while !buf.is_empty() {
            let chunk_len = buf.len().min(MAX_PACKET_SIZE);
            let (chunk, rest) = buf.split_at(chunk_len);

            let enc_len =
                state.aead.seal(&state.nonce, &(chunk_len as u16).to_be_bytes());
            increase_nonce(&mut state.nonce);
            let enc_payload = state.aead.seal(&state.nonce, chunk);
            increase_nonce(&mut state.nonce);

            self.conn.write_all(&enc_len).await?;
            self.conn.write_all(&enc_payload).await?;
            buf = rest;
        }
        Ok(())
    }
}

#[async_trait]
impl crate::relay::StreamRelay for SsServerStream {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            // first consume the already-decrypted buffer (early data or leftovers from a previous chunk).
            if self.read_buf_pos < self.read_buf.len() {
                let avail = self.read_buf.len() - self.read_buf_pos;
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(
                    &self.read_buf[self.read_buf_pos..self.read_buf_pos + n],
                );
                self.read_buf_pos += n;
                if self.read_buf_pos >= self.read_buf.len() {
                    self.read_buf = Vec::new();
                    self.read_buf_pos = 0;
                }
                return Ok(n);
            }
            match self.read_chunk().await? {
                Some(payload) => {
                    self.read_buf = payload;
                    self.read_buf_pos = 0;
                },
                None => return Ok(0),
            }
        }
    }

    async fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if self.write_state.is_none() {
            self.write_response(buf).await?;
        } else {
            self.write_data_chunks(buf).await?;
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.conn.shutdown().await
    }
}

// ─── UDP ────────────────────────────────────────────────────────────────────

/// Parse a UDP request packet by method (no session state involved; the replay check happens at session accept).
fn parse_udp_request(svc: &SsService, packet: &[u8]) -> io::Result<UdpRequest> {
    match svc.kind {
        MethodKind::ChaCha20Poly1305 => parse_udp_request_chacha(svc, packet),
        _ => parse_udp_request_aes(svc, packet),
    }
}

/// Parsed UDP request: header fields + AEAD-decrypted body + identified user PSK.
struct UdpRequest {
    /// Client session id.
    session_id: u64,
    packet_id: u64,
    /// Request body plaintext: type(1) || timestamp(8) || paddingLen(2) || padding || socksaddr || payload.
    body: Vec<u8>,
    /// Identified user PSK (for deriving response-direction keys).
    psk: Vec<u8>,
}

/// AES method request: `ECB(sessionId||packetId) || [EIH blocks...] || AEAD(body)`.
/// Try each user entry (header ECB + EIH chain + body AEAD); a hit identifies the user.
fn parse_udp_request_aes(
    svc: &SsService, packet: &[u8],
) -> io::Result<UdpRequest> {
    if packet.len() < PACKET_MINIMAL_HEADER_SIZE {
        return Err(bad_request("packet too short"));
    }

    for user in &svc.users {
        if let Some((psk, session_id, packet_id, body)) =
            user.try_udp_packet_aes(svc.kind, svc.ksl, packet)
        {
            return Ok(UdpRequest {
                session_id,
                packet_id,
                body,
                psk,
            });
        }
    }
    Err(bad_request("invalid request: no user key matches"))
}

/// chacha method request: `nonce24 || XChaCha(sessionId||packetId||body)`,
/// with the PSK used directly as the key. Try each user PSK; a hit identifies the user.
fn parse_udp_request_chacha(
    svc: &SsService, packet: &[u8],
) -> io::Result<UdpRequest> {
    if packet.len() < PACKET_NONCE_SIZE + PACKET_MINIMAL_HEADER_SIZE {
        return Err(bad_request("packet too short"));
    }
    let n: Nonce<XChaCha20Poly1305> = packet[..PACKET_NONCE_SIZE]
        .try_into()
        .expect("nonce must be 24 bytes");
    // chacha does not support EIH; user entries are always a single PSK segment.
    for user in &svc.users {
        let psk = &user.psks[0];
        let cipher = XChaCha20Poly1305::new_from_slice(psk)
            .expect("invalid PSK length for XChaCha20Poly1305");
        let Ok(plain) = cipher.decrypt(&n, &packet[PACKET_NONCE_SIZE..]) else {
            continue;
        };
        if plain.len() < 16 {
            return Err(bad_request("decrypted packet too short"));
        }
        return Ok(UdpRequest {
            session_id: u64::from_be_bytes(
                plain[0..8].try_into().expect("session id"),
            ),
            packet_id: u64::from_be_bytes(
                plain[8..16].try_into().expect("packet id"),
            ),
            body: plain[16..].to_vec(),
            psk: psk.clone(),
        });
    }
    Err(bad_request("invalid request: no user key matches"))
}

/// Request body: type(1) || timestamp(8) || paddingLen(2) || padding || socksaddr || payload.
fn parse_udp_body(body: &[u8]) -> io::Result<(Vec<u8>, Destination)> {
    if body.len() < 1 + 8 + 2 {
        return Err(bad_request("packet body too short"));
    }
    if body[0] != HEADER_TYPE_CLIENT {
        return Err(bad_request(format!(
            "bad header type: expected {HEADER_TYPE_CLIENT}, got {}",
            body[0]
        )));
    }
    let epoch = u64::from_be_bytes(body[1..9].try_into().expect("timestamp"));
    check_timestamp(epoch)?;
    let padding_len = u16::from_be_bytes([body[9], body[10]]) as usize;
    let offset = 11 + padding_len;
    if offset > body.len() {
        return Err(bad_request("padding length exceeds body"));
    }
    let (dest, addr_len) = deserialize_socks_addr(&body[offset..])
        .map_err(|e| bad_request(format!("socks addr: {e}")))?;
    Ok((body[offset + addr_len..].to_vec(), dest))
}

/// Core state of a UDP session for one client source: replay window on the decrypt side +
/// server sessionId / packet number / keys on the response side.
struct UdpSessionCore {
    kind: MethodKind,
    /// PSK for responses (= most recently identified user PSK; single user = server PSK).
    psk: Vec<u8>,
    // ── client -> server ──
    session_id: u64,
    window: SlidingWindow,
    /// Previous client session (demoted on sessionId rotation, keeping its replay window).
    last_session_id: u64,
    last_window: SlidingWindow,
    // ── server -> client ──
    server_session_id: u64,
    server_packet_id: u64,
    /// Last activity time (for the idle scan).
    last_activity: Instant,
}

impl UdpSessionCore {
    fn new(kind: MethodKind, psk: Vec<u8>, session_id: u64) -> Self {
        let mut id_bytes = [0u8; 8];
        fill_random(&mut id_bytes);
        Self {
            kind,
            psk,
            session_id,
            window: SlidingWindow::new(),
            last_session_id: 0,
            last_window: SlidingWindow::new(),
            server_session_id: u64::from_be_bytes(id_bytes),
            server_packet_id: 0,
            last_activity: Instant::now(),
        }
    }

    /// Window check -> parse body -> mark window; rotate the session when the client sessionId changes
    /// (new window + rebuild server session; the old window is demoted but kept to suppress cross-session replay).
    fn accept(&mut self, req: UdpRequest) -> io::Result<(Vec<u8>, Destination)> {
        let is_current = req.session_id == self.session_id;
        let is_previous = !is_current && req.session_id == self.last_session_id;
        if !is_current && !is_previous {
            self.last_session_id =
                std::mem::replace(&mut self.session_id, req.session_id);
            self.last_window =
                std::mem::take(&mut self.window);
            let mut id_bytes = [0u8; 8];
            fill_random(&mut id_bytes);
            self.server_session_id = u64::from_be_bytes(id_bytes);
            self.server_packet_id = 0;
            self.psk = req.psk;
        }

        // sing order: check -> AEAD decrypt -> add -> parse fields; decryption is already done in
        // parse_udp_request, only parsing remains here.
        if is_current {
            if !self.window.check(req.packet_id) {
                return Err(bad_request("packet id not unique"));
            }
        } else if is_previous && !self.last_window.check(req.packet_id) {
            return Err(bad_request("packet id not unique"));
        }

        let parsed = parse_udp_body(&req.body);

        // count on successful decryption (marked even if parsing fails, consistent with sing).
        if is_previous {
            self.last_window.add(req.packet_id);
        } else {
            self.window.add(req.packet_id);
        }
        self.last_activity = Instant::now();

        parsed
    }

    /// Build the server response packet and advance the packet number (sing `serverPacketWriter.WritePacket`).
    ///
    /// AES: `ECB(server sessionId||packet number) || AEAD(type=1+ts+client sessionId+padding+addr+payload)`,
    /// AEAD key = `SessionKey(psk, server sessionId bytes)`, nonce = unencrypted header[4..16].
    /// chacha: `nonce24 || XChaCha(all the fields above)`, with the PSK used directly as the key.
    fn build_response(&mut self, payload: &[u8], dest: &Destination) -> Vec<u8> {
        let packet_id = self.server_packet_id;
        self.server_packet_id = packet_id.wrapping_add(1);
        let padding_len = compute_padding_len(payload.len(), dest.port);
        let addr = serialize_socks_addr(dest);

        match self.kind {
            MethodKind::ChaCha20Poly1305 => {
                let mut nonce = [0u8; PACKET_NONCE_SIZE];
                fill_random(&mut nonce);
                let mut plain = Vec::with_capacity(
                    16 + 1 + 8 + 2 + padding_len + addr.len() + payload.len(),
                );
                plain.extend_from_slice(&self.server_session_id.to_be_bytes());
                plain.extend_from_slice(&packet_id.to_be_bytes());
                plain.push(HEADER_TYPE_SERVER);
                plain.extend_from_slice(&now_secs().to_be_bytes());
                // client sessionId echo (sing `remoteSessionId`).
                plain.extend_from_slice(&self.session_id.to_be_bytes());
                plain.extend_from_slice(&(padding_len as u16).to_be_bytes());
                plain.extend_from_slice(&vec![0u8; padding_len]);
                plain.extend_from_slice(&addr);
                plain.extend_from_slice(payload);

                let cipher = XChaCha20Poly1305::new_from_slice(&self.psk)
                    .expect("invalid PSK length for XChaCha20Poly1305");
                let n: Nonce<XChaCha20Poly1305> = nonce.into();
                let sealed = cipher
                    .encrypt(&n, plain.as_ref())
                    .expect("XChaCha20Poly1305 encryption failed");
                let mut out = Vec::with_capacity(PACKET_NONCE_SIZE + sealed.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&sealed);
                out
            },
            _ => {
                let mut hdr = [0u8; 16];
                hdr[0..8].copy_from_slice(&self.server_session_id.to_be_bytes());
                hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

                let mut body = Vec::with_capacity(
                    1 + 8 + 8 + 2 + padding_len + addr.len() + payload.len(),
                );
                body.push(HEADER_TYPE_SERVER);
                body.extend_from_slice(&now_secs().to_be_bytes());
                // client sessionId echo.
                body.extend_from_slice(&self.session_id.to_be_bytes());
                body.extend_from_slice(&(padding_len as u16).to_be_bytes());
                body.extend_from_slice(&vec![0u8; padding_len]);
                body.extend_from_slice(&addr);
                body.extend_from_slice(payload);

                let key = session_subkey(&self.psk, &hdr[0..8], self.psk.len());
                let aead = SsAead::new(self.kind, &key)
                    .expect("session subkey length");
                let sealed = aead.seal(&hdr[4..16], &body);

                // ECB-encrypt the header last (the AEAD nonce must use the unencrypted header).
                AesEcb::new(&self.psk).encrypt_block(&mut hdr);
                let mut out = Vec::with_capacity(16 + sealed.len());
                out.extend_from_slice(&hdr);
                out.extend_from_slice(&sealed);
                out
            },
        }
    }
}

/// Session handle held by the dispatcher: shared core state + a packet queue toward the relay.
#[derive(Clone)]
struct UdpSessionHandle {
    core: Arc<StdMutex<UdpSessionCore>>,
    queue_tx: mpsc::Sender<(Vec<u8>, Destination)>,
}

/// UDP session dispatch: receive packets from the listening socket, route to sessions by source address;
/// on first successful decryption from a new source, submit an [`InboundConn::Udp`] to the runner.
async fn run_udp_dispatcher(
    listen: String, service: Arc<SsService>, conn_tx: mpsc::Sender<InboundConn>,
) {
    let socket = match UdpSocket::bind(&listen).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log::error!("shadowsocks inbound: failed to bind udp {listen}: {e}");
            return;
        },
    };
    log::info!("shadowsocks inbound (udp) listening on {listen}");

    let mut sessions: HashMap<SocketAddr, UdpSessionHandle> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let (n, source) = match received {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("shadowsocks inbound: udp recv error: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    },
                };
                if let Err(e) = handle_udp_packet(
                    &socket, &service, &mut sessions, &buf[..n], source, &conn_tx,
                )
                .await
                {
                    log::debug!(
                        "shadowsocks inbound: udp packet from {source}: {e}"
                    );
                } else {
                    log::trace!(
                        "shadowsocks inbound: udp packet from {source} handled"
                    );
                }
            },
            _ = sweep.tick() => {
                let before = sessions.len();
                sessions.retain(|_, h| {
                    h.core.lock().map(|c| c.last_activity.elapsed() < UDP_IDLE_AFTER)
                        .unwrap_or(false)
                });
                if sessions.len() != before {
                    log::debug!(
                        "shadowsocks inbound: swept {} idle udp sessions",
                        before - sessions.len()
                    );
                }
            },
        }
    }
}

/// Handle one UDP packet: parse -> session window check -> enqueue (a new source first establishes a
/// session and submits `InboundConn::Udp`). A parse failure just drops that packet, leaving the session intact.
async fn handle_udp_packet(
    socket: &Arc<UdpSocket>, service: &SsService,
    sessions: &mut HashMap<SocketAddr, UdpSessionHandle>, packet: &[u8],
    source: SocketAddr, conn_tx: &mpsc::Sender<InboundConn>,
) -> io::Result<()> {
    let req = parse_udp_request(service, packet)?;

    let mut new_relay = None;
    let handle = match sessions.get(&source) {
        Some(h) => h.clone(),
        None => {
            let (queue_tx, queue_rx) = mpsc::channel(UDP_QUEUE_CAPACITY);
            let core = Arc::new(StdMutex::new(UdpSessionCore::new(
                service.kind,
                req.psk.clone(),
                req.session_id,
            )));
            let h = UdpSessionHandle { core, queue_tx };
            sessions.insert(source, h.clone());
            new_relay = Some(queue_rx);
            h
        },
    };

    let (payload, dest) = {
        let mut core = handle.core.lock().expect("udp session lock");
        core.accept(req)?
    };

    if let Some(queue_rx) = new_relay.take() {
        let conn = InboundConn::Udp {
            initial_destination: dest.clone(),
            packet: Box::new(SsServerPacketRelay {
                socket: socket.clone(),
                source,
                core: handle.core.clone(),
                queue_rx,
                initial_dest: dest.clone(),
            }),
            source,
            type_: "shadowsocks".to_string(),
        };
        if conn_tx.send(conn).await.is_err() {
            sessions.remove(&source);
            return Ok(());
        }
    }

    match handle.queue_tx.try_send((payload, dest)) {
        Ok(()) => {},
        Err(mpsc::error::TrySendError::Full(_)) => {
            log::debug!(
                "shadowsocks inbound: udp queue full for {source}, dropping"
            );
        },
        Err(mpsc::error::TrySendError::Closed(_)) => {
            log::debug!("shadowsocks inbound: udp relay gone for {source}");
            sessions.remove(&source);
        },
    }
    Ok(())
}

/// [`PacketRelay`] for a server-side UDP session: decrypted client packets come from the dispatcher
/// queue; response packets are encrypted with the session core state and sent back to the client address.
struct SsServerPacketRelay {
    socket: Arc<UdpSocket>,
    source: SocketAddr,
    core: Arc<StdMutex<UdpSessionCore>>,
    queue_rx: mpsc::Receiver<(Vec<u8>, Destination)>,
    initial_dest: Destination,
}

#[async_trait]
impl crate::relay::PacketRelay for SsServerPacketRelay {
    async fn read_packet(
        &mut self, buf: &mut [u8],
    ) -> io::Result<(usize, Destination)> {
        match self.queue_rx.recv().await {
            Some((payload, dest)) => {
                let n = payload.len().min(buf.len());
                if n < payload.len() {
                    log::warn!(
                        "shadowsocks inbound: udp payload {} exceeds buffer {}, truncated",
                        payload.len(),
                        buf.len()
                    );
                }
                buf[..n].copy_from_slice(&payload[..n]);
                log::trace!("shadowsocks inbound: udp relay read {} bytes for {dest}", n);
                Ok((n, dest))
            },
            // a closed queue means the session has been cleaned up (idle scan); the session ends.
            None => {
                log::trace!("shadowsocks inbound: udp relay queue closed");
                Ok((0, self.initial_dest.clone()))
            },
        }
    }

    async fn write_packet(
        &mut self, buf: &[u8], dest: &Destination,
    ) -> io::Result<()> {
        let packet = {
            let mut core = self.core.lock().expect("udp session lock");
            core.build_response(buf, dest)
        };
        log::trace!(
            "shadowsocks inbound: udp reply {} bytes to {source}",
            packet.len(),
            source = self.source
        );
        self.socket.send_to(&packet, self.source).await?;
        Ok(())
    }

    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::Address;
    use crate::outbound::shadowsocks::cipher::MAX_PADDING_LENGTH;
    use crate::outbound::shadowsocks::cipher::CipherMethod;
    use crate::outbound::shadowsocks::packet::SsUdpRelay;
    use crate::outbound::shadowsocks::stream::SsTcpStream;
    use crate::relay::PacketRelay;
    use crate::relay::StreamRelay;
    use base64::Engine;
    use tokio::net::UdpSocket;

    // ── helpers ────────────────────────────────────────────────────────────

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    fn psk_of_len(len: usize, fill: u8) -> String {
        b64(&vec![fill; len])
    }

    fn test_dest() -> Destination {
        Destination::new(Address::Domain("example.com".to_string()), 443)
    }

    /// Create a connected loopback TCP pair `(client, server)`.
    async fn make_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect =
            tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        let client = connect.await.unwrap();
        (client, server)
    }

    /// Manually construct a client TCP request (mirroring the outbound `SsTcpStream::do_handshake_write`,
    /// single-PSK request format): `salt || enc(fixed) || enc(varHeader)`.
    fn build_client_request(
        kind: MethodKind, psk: &[u8], salt: &[u8], ts: u64, dest: &Destination,
        padding_len: usize, early_data: &[u8],
    ) -> Vec<u8> {
        let aead = SsAead::new(
            kind,
            &session_subkey(psk, salt, kind.key_salt_length()),
        )
        .unwrap();
        let mut nonce = [0u8; NONCE_SIZE];

        let addr = serialize_socks_addr(dest);
        let var_header_len = addr.len() + 2 + padding_len + early_data.len();
        let mut fixed = Vec::with_capacity(REQUEST_HEADER_FIXED_CHUNK_LENGTH);
        fixed.push(HEADER_TYPE_CLIENT);
        fixed.extend_from_slice(&ts.to_be_bytes());
        fixed.extend_from_slice(&(var_header_len as u16).to_be_bytes());
        let enc_fixed = aead.seal(&nonce, &fixed);
        increase_nonce(&mut nonce);

        let mut var = addr;
        var.extend_from_slice(&(padding_len as u16).to_be_bytes());
        var.extend_from_slice(&vec![0u8; padding_len]);
        var.extend_from_slice(early_data);
        let enc_var = aead.seal(&nonce, &var);

        let mut out = salt.to_vec();
        out.extend_from_slice(&enc_fixed);
        out.extend_from_slice(&enc_var);
        out
    }

    /// Manually construct a single-user AES UDP request packet: `ECB(hdr) || AEAD(body)`.
    fn build_udp_request_aes(
        kind: MethodKind, psk: &[u8], session_id: u64, packet_id: u64,
        dest: &Destination, payload: &[u8], padding_len: usize,
    ) -> Vec<u8> {
        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(&session_id.to_be_bytes());
        hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

        let addr = serialize_socks_addr(dest);
        let mut body =
            Vec::with_capacity(11 + padding_len + addr.len() + payload.len());
        body.push(HEADER_TYPE_CLIENT);
        body.extend_from_slice(&now_secs().to_be_bytes());
        body.extend_from_slice(&(padding_len as u16).to_be_bytes());
        body.extend_from_slice(&vec![0u8; padding_len]);
        body.extend_from_slice(&addr);
        body.extend_from_slice(payload);

        let key = session_subkey(psk, &hdr[0..8], psk.len());
        let aead = SsAead::new(kind, &key).unwrap();
        let sealed = aead.seal(&hdr[4..16], &body);

        AesEcb::new(psk).encrypt_block(&mut hdr);
        let mut out = hdr.to_vec();
        out.extend_from_slice(&sealed);
        out
    }

    /// Construct a valid UDP request body plaintext (for directly testing the accept/parse path).
    fn udp_body_for(dest: &Destination, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(HEADER_TYPE_CLIENT);
        body.extend_from_slice(&now_secs().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&serialize_socks_addr(dest));
        body.extend_from_slice(payload);
        body
    }

    // ── ReplayFilter ───────────────────────────────────────────────────────

    #[test]
    fn replay_filter_accepts_once() {
        let mut f = ReplayFilter::new();
        assert!(f.check(b"salt-a"));
        assert!(!f.check(b"salt-a"), "replay must be rejected");
        assert!(f.check(b"salt-b"), "different salt must be accepted");
    }

    #[test]
    fn replay_filter_expires() {
        let mut f = ReplayFilter::new();
        let now = Instant::now();
        assert!(f.check_at(b"salt", now));
        // replay within the window is rejected.
        assert!(!f.check_at(b"salt", now + Duration::from_secs(30)));
        // past the window the same salt is allowed again (and triggers cleanup).
        assert!(f.check_at(b"salt", now + Duration::from_secs(61)));
        assert!(!f.check_at(b"salt", now + Duration::from_secs(62)));
    }

    // ── SsService::from_parts ──────────────────────────────────────────────

    #[test]
    fn service_parses_valid_configs() {
        // single-segment password = single-PSK user.
        let svc =
            SsService::from_parts("2022-blake3-aes-128-gcm", &[psk_of_len(16, 1)])
                .unwrap();
        assert_eq!(svc.ksl, 16);
        assert_eq!(svc.users.len(), 1);
        assert_eq!(svc.users[0].psks.len(), 1);
        assert_eq!(svc.users[0].eih_len(), 0);

        // multiple user entries (each single-segment).
        let svc = SsService::from_parts(
            "2022-blake3-aes-256-gcm",
            &[psk_of_len(32, 1), psk_of_len(32, 2), psk_of_len(32, 3)],
        )
        .unwrap();
        assert_eq!(svc.users.len(), 3);

        // same shape as the outbound: colon multi-segment password (iPSK:userPSK), one EIH block.
        let two = format!("{}:{}", psk_of_len(32, 1), psk_of_len(32, 2));
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[two]).unwrap();
        assert_eq!(svc.users[0].psks.len(), 2);
        assert_eq!(svc.users[0].eih_len(), 16);
    }

    #[test]
    fn service_rejects_bad_configs() {
        // unknown method
        assert!(SsService::from_parts("aes-256-cfb", &[psk_of_len(32, 1)]).is_err());
        // empty PSK list
        assert!(
            SsService::from_parts("2022-blake3-aes-256-gcm", &[] as &[String])
                .is_err()
        );
        // empty PSK
        assert!(SsService::from_parts("2022-blake3-aes-256-gcm", &["".to_string()])
            .is_err());
        // wrong PSK length
        assert!(SsService::from_parts(
            "2022-blake3-aes-256-gcm",
            &[psk_of_len(16, 1)]
        )
        .is_err());
        // one segment of a colon multi-segment password has the wrong length
        let bad_chain = format!("{}:{}", psk_of_len(32, 1), psk_of_len(16, 2));
        assert!(SsService::from_parts("2022-blake3-aes-256-gcm", &[bad_chain])
            .is_err());
        // chacha does not support multi-segment (same as the outbound)
        let two = format!("{}:{}", psk_of_len(32, 1), psk_of_len(32, 2));
        assert!(SsService::from_parts("2022-blake3-chacha20-poly1305", &[two])
            .is_err());
    }

    // ── TCP handshake ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn tcp_accept_parses_request_and_early_data() {
        let kind = MethodKind::Aes128Gcm;
        let psk = psk_of_len(16, 0x42);
        let svc = SsService::from_parts("2022-blake3-aes-128-gcm", &[&psk])
            .unwrap();
        let (mut client, server) = make_pair().await;

        let salt = [0x5Au8; 16];
        let early = b"GET / HTTP/1.1".to_vec();
        let request = build_client_request(
            kind,
            &base64::engine::general_purpose::STANDARD.decode(&psk).unwrap(),
            &salt,
            now_secs(),
            &test_dest(),
            32,
            &early,
        );

        let (mut stream, dest) = {
            use tokio::io::AsyncWriteExt;
            client.write_all(&request).await.unwrap();
            drop(client); // write side closed (FIN), request bytes already buffered
            SsServerStream::accept(server, &svc).await.unwrap()
        };
        assert_eq!(dest, test_dest());

        // early data is immediately readable.
        let mut buf = vec![0u8; 128];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &early[..]);
    }

    #[tokio::test]
    async fn tcp_rejects_salt_replay() {
        let kind = MethodKind::Aes256Gcm;
        let psk = psk_of_len(32, 0x42);
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[&psk])
                .unwrap();
        let psk_bytes =
            base64::engine::general_purpose::STANDARD.decode(&psk).unwrap();
        let salt = [0x77u8; 32];
        let request = build_client_request(
            kind, &psk_bytes, &salt, now_secs(), &test_dest(), 16, b"hi",
        );

        let (mut client, server) = make_pair().await;
        {
            use tokio::io::AsyncWriteExt;
            client.write_all(&request).await.unwrap();
            drop(client);
        }
        let (_stream, _dest) =
            SsServerStream::accept(server, &svc).await.unwrap();

        // a second connection with the same salt is rejected.
        let (mut client2, server2) = make_pair().await;
        {
            use tokio::io::AsyncWriteExt;
            client2.write_all(&request).await.unwrap();
            drop(client2);
        }
        let err = SsServerStream::accept(server2, &svc)
            .await
            .err()
            .expect("accept should fail");
        assert!(err.to_string().contains("salt not unique"), "{err}");
    }

    #[tokio::test]
    async fn tcp_rejects_unknown_psk() {
        let kind = MethodKind::Aes256Gcm;
        let real_psk = [0x42u8; 32];
        let svc = SsService::from_parts(
            "2022-blake3-aes-256-gcm",
            &[b64(&real_psk)],
        )
        .unwrap();
        let wrong_psk = [0x00u8; 32];
        let request = build_client_request(
            kind, &wrong_psk, &[0u8; 32], now_secs(), &test_dest(), 16, b"hi",
        );

        let (mut client, server) = make_pair().await;
        {
            use tokio::io::AsyncWriteExt;
            client.write_all(&request).await.unwrap();
            drop(client);
        }
        let err = SsServerStream::accept(server, &svc)
            .await
            .err()
            .expect("accept should fail");
        assert!(err.to_string().contains("no user key matches"), "{err}");
    }

    #[tokio::test]
    async fn tcp_rejects_bad_timestamp() {
        let kind = MethodKind::Aes256Gcm;
        let psk = psk_of_len(32, 0x42);
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[&psk])
                .unwrap();
        let psk_bytes =
            base64::engine::general_purpose::STANDARD.decode(&psk).unwrap();
        let request = build_client_request(
            kind,
            &psk_bytes,
            &[1u8; 32],
            now_secs() - 120, // exceeds the 30s tolerance
            &test_dest(),
            16,
            b"hi",
        );

        let (mut client, server) = make_pair().await;
        {
            use tokio::io::AsyncWriteExt;
            client.write_all(&request).await.unwrap();
            drop(client);
        }
        let err = SsServerStream::accept(server, &svc)
            .await
            .err()
            .expect("accept should fail");
        assert!(err.to_string().contains("timestamp"), "{err}");
    }

    #[tokio::test]
    async fn tcp_rejects_missing_padding_and_payload() {
        let kind = MethodKind::Aes256Gcm;
        let psk = psk_of_len(32, 0x42);
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[&psk])
                .unwrap();
        let psk_bytes =
            base64::engine::general_purpose::STANDARD.decode(&psk).unwrap();
        // padding = 0 and no early data -> sing ErrNoPadding.
        let request = build_client_request(
            kind, &psk_bytes, &[2u8; 32], now_secs(), &test_dest(), 0, b"",
        );

        let (mut client, server) = make_pair().await;
        {
            use tokio::io::AsyncWriteExt;
            client.write_all(&request).await.unwrap();
            drop(client);
        }
        let err = SsServerStream::accept(server, &svc)
            .await
            .err()
            .expect("accept should fail");
        assert!(
            err.to_string().contains("missing payload or padding"),
            "{err}"
        );
    }

    /// multi-user: each user's PSK can independently complete the handshake (tried PSK by PSK).
    #[tokio::test]
    async fn tcp_accept_each_user_psk() {
        let kind = MethodKind::Aes256Gcm;
        let psk_a = psk_of_len(32, 0x11);
        let psk_b = psk_of_len(32, 0x22);
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[psk_a, psk_b])
                .unwrap();

        for (i, psk) in [psk_of_len(32, 0x11), psk_of_len(32, 0x22)]
            .into_iter()
            .enumerate()
        {
            let salt = [i as u8 + 1; 32];
            let early = format!("user {i} early data").into_bytes();
            let request = build_client_request(
                kind,
                &base64::engine::general_purpose::STANDARD.decode(&psk).unwrap(),
                &salt,
                now_secs(),
                &test_dest(),
                8,
                &early,
            );

            let (mut client, server) = make_pair().await;
            {
                use tokio::io::AsyncWriteExt;
                client.write_all(&request).await.unwrap();
                drop(client);
            }
            let (mut stream, dest) =
                SsServerStream::accept(server, &svc).await.unwrap();
            assert_eq!(dest, test_dest());
            let mut buf = vec![0u8; 128];
            let n = stream.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &early[..], "user {i}");
        }
    }

    // ── TCP full round trip (real outbound client stream) ─────────────────────

    async fn tcp_loopback(method_name: &str) {
        let ksl = if method_name == "2022-blake3-aes-128-gcm" { 16 } else { 32 };
        let psk = psk_of_len(ksl, 0x42);
        tcp_loopback_with(method_name, &psk, &psk).await;
    }

    /// `server_user_password` and `client_password` are the same string (mirrored design):
    /// single segment = single PSK; colon multi-segment = iPSK:userPSK (EIH chain + last-segment session key).
    async fn tcp_loopback_with(
        method_name: &str, server_user_password: &str, client_password: &str,
    ) {
        let svc =
            SsService::from_parts(method_name, &[server_user_password]).unwrap();
        let method =
            CipherMethod::new(method_name, client_password).expect("client method");
        let dest = test_dest();

        let (client_conn, server_conn) = make_pair().await;

        let payload1 = b"hello early".to_vec();
        let payload2 = vec![0x5Bu8; 40000]; // exceeds the request buffer -> early + chunked
        let mut expected = payload1.clone();
        expected.extend_from_slice(&payload2);
        let response1: &[u8] = b"HTTP/1.1 200 OK";
        let response2: &[u8] = &vec![0x77u8; 17000]; // first chunk + subsequent chunks

        let client_task = tokio::spawn(async move {
            let mut s = SsTcpStream::new(client_conn, method, dest);
            s.write(&payload1).await.unwrap();
            s.write(&payload2).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        });

        let (mut server, parsed_dest) =
            SsServerStream::accept(server_conn, &svc).await.unwrap();
        assert_eq!(parsed_dest, test_dest());

        // read to EOF (client shutdown), validate the request payload.
        let mut received = Vec::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = server.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, expected);

        // response: first write (response header + first chunk) + subsequent writes (data chunks).
        server.write(response1).await.unwrap();
        server.write(response2).await.unwrap();
        drop(server); // client reads EOF

        let got = client_task.await.unwrap();
        let mut expected_resp = response1.to_vec();
        expected_resp.extend_from_slice(response2);
        assert_eq!(got, expected_resp);
    }

    #[tokio::test]
    async fn tcp_loopback_aes128() {
        tcp_loopback("2022-blake3-aes-128-gcm").await;
    }

    #[tokio::test]
    async fn tcp_loopback_aes256() {
        tcp_loopback("2022-blake3-aes-256-gcm").await;
    }

    #[tokio::test]
    async fn tcp_loopback_chacha20() {
        tcp_loopback("2022-blake3-chacha20-poly1305").await;
    }

    // ── UDP ────────────────────────────────────────────────────────────────

    /// single-user UDP bidirectional round trip: a real `SsUdpRelay` as the client.
    async fn udp_loopback(method_name: &str) {
        let psk = psk_of_len(32, 0x77);
        udp_loopback_with(method_name, &psk, &psk).await;
    }

    /// UDP bidirectional round trip (server user entry and client password are the same string, multi-segment supported).
    async fn udp_loopback_with(
        method_name: &str, server_user_password: &str, client_password: &str,
    ) {
        let svc =
            SsService::from_parts(method_name, &[server_user_password]).unwrap();
        let method =
            CipherMethod::new(method_name, client_password).unwrap();

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_sock.connect(server_addr).await.unwrap();
        let mut relay = SsUdpRelay::new(client_sock, method);

        let dest = Destination::new(Address::Ipv4([8, 8, 8, 8]), 53);
        let payload = b"hello ss2022 udp";

        // client -> server.
        relay.write_packet(payload, &dest).await.unwrap();
        let mut buf = vec![0u8; 65535];
        let (n, from) = server_sock.recv_from(&mut buf).await.unwrap();
        let first_packet = buf[..n].to_vec();
        let req = parse_udp_request(&svc, &first_packet).unwrap();
        let mut core =
            UdpSessionCore::new(svc.kind, req.psk.clone(), req.session_id);
        let (got, got_dest) = core.accept(req).unwrap();
        assert_eq!(&got, payload);
        assert_eq!(got_dest, dest);

        // server -> client (response header carries the client sessionId echo).
        let reply = b"pong from server";
        let packet = core.build_response(reply, &dest);
        server_sock.send_to(&packet, from).await.unwrap();
        let mut rbuf = vec![0u8; 65535];
        let (rn, rdest) = relay.read_packet(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..rn], reply);
        assert_eq!(rdest, dest);

        // second packet in the same session works normally.
        relay.write_packet(b"second", &dest).await.unwrap();
        let (n, _) = server_sock.recv_from(&mut buf).await.unwrap();
        let req = parse_udp_request(&svc, &buf[..n]).unwrap();
        core.accept(req).unwrap();

        // replay the first packet -> replay rejected.
        let req = parse_udp_request(&svc, &first_packet).unwrap();
        let err = core.accept(req).expect_err("accept should fail");
        assert!(err.to_string().contains("packet id not unique"), "{err}");
    }

    #[tokio::test]
    async fn udp_loopback_aes256() {
        udp_loopback("2022-blake3-aes-256-gcm").await;
    }

    #[tokio::test]
    async fn udp_loopback_chacha20() {
        udp_loopback("2022-blake3-chacha20-poly1305").await;
    }

    /// multi-user UDP: each user's PSK parses their own packets, unknown PSK rejected.
    #[tokio::test]
    async fn udp_multi_user_requests() {
        let kind = MethodKind::Aes256Gcm;
        let psk_a = psk_of_len(32, 0x11);
        let psk_b = psk_of_len(32, 0x22);
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[psk_a, psk_b])
                .unwrap();
        let dest = Destination::new(Address::Ipv4([1, 1, 1, 1]), 443);

        for (i, psk_bytes) in [[0x11u8; 32], [0x22u8; 32]]
            .into_iter()
            .enumerate()
        {
            let packet = build_udp_request_aes(
                kind,
                &psk_bytes,
                0x0102030405060708 + i as u64,
                i as u64,
                &dest,
                format!("packet from user {i}").as_bytes(),
                0,
            );
            let req = parse_udp_request(&svc, &packet).unwrap();
            assert_eq!(req.psk, psk_bytes, "must identify the initiating user's PSK");
            let mut core =
                UdpSessionCore::new(svc.kind, req.psk.clone(), req.session_id);
            let (payload, got_dest) = core.accept(req).unwrap();
            assert_eq!(got_dest, dest);
            assert_eq!(payload, format!("packet from user {i}").as_bytes());
        }

        // unknown PSK -> rejected.
        let packet = build_udp_request_aes(
            kind,
            &[0x99u8; 32],
            0x1111111111111111,
            0,
            &dest,
            b"x",
            0,
        );
        let err = parse_udp_request(&svc, &packet)
            .err()
            .expect("parse should fail");
        assert!(err.to_string().contains("no user key matches"), "{err}");
    }

    #[tokio::test]
    async fn udp_session_rotation() {
        let kind = MethodKind::Aes256Gcm;
        let psk_bytes = [0x77u8; 32];
        let dest = Destination::new(Address::Domain("dns.google".to_string()), 53);

        let mut core = UdpSessionCore::new(kind, psk_bytes.to_vec(), 100);
        // session 100, packetId 0.
        let req = UdpRequest {
            session_id: 100,
            packet_id: 0,
            body: udp_body_for(&dest, b"a"),
            psk: psk_bytes.to_vec(),
        };
        core.accept(req).unwrap();
        // session 100, packetId 1.
        let req = UdpRequest {
            session_id: 100,
            packet_id: 1,
            body: udp_body_for(&dest, b"b"),
            psk: psk_bytes.to_vec(),
        };
        core.accept(req).unwrap();

        // rotate to session 200 (new window).
        let req = UdpRequest {
            session_id: 200,
            packet_id: 0,
            body: udp_body_for(&dest, b"c"),
            psk: psk_bytes.to_vec(),
        };
        core.accept(req).unwrap();
        assert_eq!(core.session_id, 200);
        assert_eq!(core.last_session_id, 100);

        // a packet from session 100 is still validated against its old window (replay rejected).
        let req = UdpRequest {
            session_id: 100,
            packet_id: 0,
            body: udp_body_for(&dest, b"d"),
            psk: psk_bytes.to_vec(),
        };
        let err = core.accept(req).expect_err("accept should fail");
        assert!(err.to_string().contains("packet id not unique"), "{err}");

        // a new packetId from session 100 works (old window).
        let req = UdpRequest {
            session_id: 100,
            packet_id: 2,
            body: udp_body_for(&dest, b"e"),
            psk: psk_bytes.to_vec(),
        };
        core.accept(req).unwrap();
    }

    #[test]
    fn parse_udp_body_validates() {
        let dest = test_dest();
        let body = udp_body_for(&dest, b"payload");
        let (payload, parsed) = parse_udp_body(&body).unwrap();
        assert_eq!(payload, b"payload");
        assert_eq!(parsed, dest);

        // with padding.
        let mut padded = udp_body_for(&dest, b"p");
        padded[9..11].copy_from_slice(&24u16.to_be_bytes());
        padded.splice(11..11, vec![0u8; 24]);
        let (payload, _) = parse_udp_body(&padded).unwrap();
        assert_eq!(payload, b"p");

        // bad header type.
        let mut bad = udp_body_for(&dest, b"x");
        bad[0] = HEADER_TYPE_SERVER;
        assert!(parse_udp_body(&bad).is_err());

        // bad timestamp.
        let mut bad = udp_body_for(&dest, b"x");
        let old = (now_secs() - 3600).to_be_bytes();
        bad[1..9].copy_from_slice(&old);
        assert!(parse_udp_body(&bad).is_err());

        // padding out of bounds.
        let mut bad = udp_body_for(&dest, b"x");
        bad[9..11].copy_from_slice(&900u16.to_be_bytes());
        assert!(parse_udp_body(&bad).is_err());

        // body too short.
        assert!(parse_udp_body(&[0u8; 5]).is_err());
    }

    #[tokio::test]
    async fn udp_request_too_short() {
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[psk_of_len(32, 1)])
                .unwrap();
        let err = parse_udp_request(&svc, &[0u8; 10])
            .err()
            .expect("parse should fail");
        assert!(err.to_string().contains("packet too short"), "{err}");

        let chacha = SsService::from_parts(
            "2022-blake3-chacha20-poly1305",
            &[psk_of_len(32, 1)],
        )
        .unwrap();
        let err = parse_udp_request(&chacha, &[0u8; 40])
            .err()
            .expect("parse should fail");
        assert!(err.to_string().contains("packet too short"), "{err}");
    }

    // ── multi-segment password (same shape as outbound) ───────────────────────

    /// The server user entry and the client password are both "iPSK:userPSK": a real outbound
    /// generates the EIH chain, the server validates the chain and derives the session key from the last
    #[tokio::test]
    async fn tcp_loopback_multi_segment_password() {
        let ipsk = psk_of_len(32, 0x11);
        let user_psk = psk_of_len(32, 0x22);
        let password = format!("{ipsk}:{user_psk}");
        tcp_loopback_with("2022-blake3-aes-256-gcm", &password, &password).await;
    }

    /// UDP bidirectional round trip with a multi-segment password (EIH block + last-segment session key).
    #[tokio::test]
    async fn udp_loopback_multi_segment_password() {
        let ipsk = psk_of_len(32, 0x11);
        let user_psk = psk_of_len(32, 0x22);
        let password = format!("{ipsk}:{user_psk}");
        udp_loopback_with("2022-blake3-aes-256-gcm", &password, &password).await;
    }

    /// three-segment password (iPSK:u1:u2, two EIH + last-segment session key).
    #[tokio::test]
    async fn tcp_loopback_three_segment_password() {
        let password = format!(
            "{}:{}:{}",
            psk_of_len(32, 0x11),
            psk_of_len(32, 0x22),
            psk_of_len(32, 0x33)
        );
        tcp_loopback_with("2022-blake3-aes-256-gcm", &password, &password).await;
    }

    /// a multi-segment client with a mismatched iPSK is rejected (EIH chain validation fails -> no user key matches).
    #[tokio::test]
    async fn tcp_rejects_wrong_identity_psk() {
        let user_psk = psk_of_len(32, 0x22);
        let server_password = format!("{}:{}", psk_of_len(32, 0x11), user_psk);
        let client_password =
            format!("{}:{}", psk_of_len(32, 0x99), user_psk); // different iPSK
        let svc =
            SsService::from_parts("2022-blake3-aes-256-gcm", &[server_password])
                .unwrap();
        let method =
            CipherMethod::new("2022-blake3-aes-256-gcm", &client_password)
                .unwrap();
        let dest = test_dest();

        let (client_conn, server_conn) = make_pair().await;
        let client_task = tokio::spawn(async move {
            let mut s = SsTcpStream::new(client_conn, method, dest);
            s.write(b"hello").await.unwrap();
            let mut buf = vec![0u8; 64];
            s.read(&mut buf).await
        });

        let err = SsServerStream::accept(server_conn, &svc)
            .await
            .err()
            .expect("accept should fail");
        assert!(err.to_string().contains("no user key matches"), "{err}");
        // client fails to read the response (server has disconnected).
        assert!(client_task.await.unwrap().is_err());
    }

    // ── constant consistency ───────────────────────────────────────────────────

    #[test]
    fn constants_match_sing() {
        assert_eq!(PACKET_MINIMAL_HEADER_SIZE, 30);
        assert_eq!(MAX_PADDING_LENGTH, 900);
        assert_eq!(MAX_PACKET_SIZE, 16383);
    }
}
