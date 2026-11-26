//! Carrier-blind client session: one ClientID, one ARQ stream, one AEAD
//! pair. xdns and xicmp share everything here and differ only in their
//! [`SessionCarrier`]: how a frame leaves the device, what a downlink
//! message looks like, and when the session asks for downlink.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::inbound::Destination;
use crate::protocol::carrier::encode_dest;
use crate::protocol::carrier::ArqReceiver;
use crate::protocol::carrier::ArqSender;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::carrier::split_records;
use crate::protocol::carrier::UplinkFrame;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::carrier::FLAG_POLL;
use crate::protocol::carrier::SESSION_IDLE_TIMEOUT;
use crate::relay::StreamRelay;

/// Session stream prelude: version, mode, and (TCP only) the SOCKS-encoded
/// target; UDP sessions carry UoT frames with per-packet targets.
pub(crate) const STREAM_VERSION: u8 = 0x01;
pub(crate) const MODE_TCP: u8 = 0x01;
pub(crate) const MODE_UDP: u8 = 0x02;

/// Control messages from the relay front-end to the session task.
#[derive(Debug)]
pub(crate) enum Ctrl {
    /// App closed the write side ([`StreamRelay::shutdown`]).
    Fin,
}

/// One downlink message: the server's ACK of our uplink, its records, and
/// the wire ClientID those records were sealed with.
pub(crate) struct Downlink {
    pub batch: DownlinkBatch,
    pub aad: [u8; 8],
}

/// Outcome of waiting for a downlink message.
pub(crate) enum Recv {
    Batch(Downlink),
    /// Carried nothing applicable (a kernel echo, an unrelated answer).
    Ignored,
    /// The carrier is gone.
    Closed,
}

/// The carrier-specific half of a client session.
#[async_trait]
pub(crate) trait SessionCarrier: Send {
    /// SACK ranges an uplink frame may carry.
    fn ack_window(&self, pull: bool) -> u8;

    /// Send one sealed uplink frame.
    async fn send_frame(&mut self, frame: &UplinkFrame);

    /// Wait for the next downlink message.
    async fn recv(&mut self) -> Recv;

    /// Open one downlink record of a message addressed to `aad`.
    fn open_record(
        &self, aad: &[u8; 8], counter: u64, ciphertext: &[u8],
    ) -> Result<Vec<u8>, ()>;

    /// Delay from session start to the first scheduled pull.
    fn first_pull_after(&self) -> Duration;

    /// Whether a pull is scheduled at all.
    fn pull_armed(&self) -> bool {
        true
    }

    /// A pull the carrier scheduled is due. Returns the delay to the next
    /// one.
    fn on_pull_due(&mut self) -> Duration;

    /// Extra pulls to send right after app data went out.
    fn extra_pulls(&self) -> usize {
        0
    }

    /// A DATA or FIN frame went out. Returns the delay for the next pull
    /// when the carrier wants one scheduled.
    fn after_uplink(&mut self) -> Option<Duration> {
        None
    }

    /// A downlink message carrying records arrived. Returns the delay for
    /// the next pull when the carrier wants one scheduled.
    fn after_downlink(&mut self) -> Option<Duration> {
        None
    }

    /// The session loop is about to start.
    async fn started(&mut self) {}

    /// The session loop has ended.
    async fn finished(&mut self) {}
}

/// First bytes of the session stream: version, mode, and (TCP only) the
/// SOCKS-encoded target.
pub(crate) fn prelude(mode: u8, dest: Option<&Destination>) -> Vec<u8> {
    let mut v = vec![STREAM_VERSION, mode];
    if let Some(d) = dest {
        v.extend_from_slice(&encode_dest(d));
    }
    v
}

/// Spawn one session over `carrier` and return the stream front-end.
pub(crate) fn spawn_session<C: SessionCarrier + 'static>(
    client_id: [u8; 8], carrier: C, chunk_size: usize, mode: u8,
    dest: Option<&Destination>,
) -> ClientStreamRelay {
    let (app_tx, app_rx) = mpsc::channel::<Vec<u8>>(64);
    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<Ctrl>(8);
    let error = Arc::new(std::sync::Mutex::new(None::<String>));

    let mut task = ClientSession {
        client_id,
        carrier,
        sender: ArqSender::new(chunk_size),
        receiver: ArqReceiver::new(),
        app_rx,
        ctrl_rx,
        data_tx,
        error: Arc::clone(&error),
        last_activity: Instant::now(),
        closed_writing: false,
        prelude: Some(prelude(mode, dest)),
    };
    tokio::spawn(async move {
        task.run().await;
    });

    ClientStreamRelay {
        app_tx,
        data_rx,
        ctrl_tx,
        error,
    }
}

struct ClientSession<C: SessionCarrier> {
    client_id: [u8; 8],
    carrier: C,
    sender: ArqSender,
    receiver: ArqReceiver,
    app_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Ctrl>,
    data_tx: mpsc::Sender<Vec<u8>>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    last_activity: Instant,
    closed_writing: bool,
    prelude: Option<Vec<u8>>,
}

impl<C: SessionCarrier> ClientSession<C> {
    async fn run(&mut self) {
        self.carrier.started().await;

        // The stream prelude (version/mode/dest) goes out as the very
        // first DATA chunk, before any app bytes.
        if let Some(prelude) = self.prelude.take() {
            self.send_chunks(&prelude).await;
        }

        let mut next_pull = Instant::now() + self.carrier.first_pull_after();
        let mut next_rto = Instant::now() + Duration::from_millis(200);

        loop {
            if self.closed_writing && self.sender.is_drained() && self.receiver.at_eof()
            {
                break;
            }
            if self.last_activity.elapsed() > SESSION_IDLE_TIMEOUT {
                self.set_error("session idle timeout".into());
                break;
            }

            tokio::select! {
                biased;

                ctrl = self.ctrl_rx.recv(), if !self.closed_writing => {
                    if matches!(ctrl, Some(Ctrl::Fin) | None) {
                        self.close_writing(&mut next_pull).await;
                    }
                },

                data = self.app_rx.recv(), if self.sender.window_open() && !self.closed_writing => {
                    match data {
                        Some(bytes) => {
                            self.last_activity = Instant::now();
                            self.send_chunks(&bytes).await;
                            for _ in 0..self.carrier.extra_pulls() {
                                self.send_pull().await;
                            }
                            self.note_uplink(&mut next_pull);
                        },
                        // Front-end dropped without shutdown — treat
                        // as Fin so the peer sees a clean EOF.
                        None => self.close_writing(&mut next_pull).await,
                    }
                },

                recv = self.carrier.recv() => {
                    match recv {
                        Recv::Batch(downlink) => {
                            self.last_activity = Instant::now();
                            if self.apply_downlink(downlink).await > 0
                                && let Some(delay) = self.carrier.after_downlink()
                            {
                                next_pull = Instant::now() + delay;
                            }
                        },
                        Recv::Ignored => self.last_activity = Instant::now(),
                        Recv::Closed => break,
                    }
                },

                _ = tokio::time::sleep_until(next_pull.into()), if self.carrier.pull_armed() => {
                    let delay = self.carrier.on_pull_due();
                    self.send_pull().await;
                    next_pull = Instant::now() + delay;
                },

                _ = tokio::time::sleep_until(next_rto.into()) => {
                    next_rto = Instant::now() + Duration::from_millis(200);
                    for (seq, bytes) in self.sender.pop_retransmits() {
                        self.send_frame(FLAG_DATA, seq, bytes).await;
                    }
                },
            }
        }

        self.carrier.finished().await;
        // Dropping data_tx signals EOF to the relay front-end.
    }

    async fn send_chunks(&mut self, bytes: &[u8]) {
        for (seq, chunk) in self.sender.push_write(bytes) {
            self.sender.on_sent(seq, chunk.clone());
            self.send_frame(FLAG_DATA, seq, chunk).await;
        }
    }

    fn note_uplink(&mut self, next_pull: &mut Instant) {
        if let Some(delay) = self.carrier.after_uplink() {
            *next_pull = Instant::now() + delay;
        }
    }

    /// Close the write side: FIN, then let the carrier react to the uplink.
    async fn close_writing(&mut self, next_pull: &mut Instant) {
        self.closed_writing = true;
        self.sender.mark_fin();
        if let Some(fin) = self.sender.fin_seq() {
            self.sender.on_sent(fin, Vec::new());
            self.send_frame(FLAG_FIN, fin, Vec::new()).await;
        }
        self.note_uplink(next_pull);
    }

    async fn send_pull(&mut self) {
        let (ack, sack) = self.receiver.ack_state(usize::from(self.carrier.ack_window(true)));
        let frame = UplinkFrame {
            client_id: self.client_id,
            qtype_code: 0,
            flags: FLAG_POLL,
            seq: 0,
            ack_cum: ack,
            sack,
            payload: Vec::new(),
        };
        self.carrier.send_frame(&frame).await;
    }

    async fn send_frame(&mut self, flags: u8, seq: u32, payload: Vec<u8>) {
        let (ack, sack) = self.receiver.ack_state(usize::from(self.carrier.ack_window(false)));
        let frame = UplinkFrame {
            client_id: self.client_id,
            qtype_code: 0,
            flags,
            seq,
            ack_cum: ack,
            sack,
            payload,
        };
        self.carrier.send_frame(&frame).await;
    }

    fn set_error(&self, e: String) {
        *self.error.lock().unwrap() = Some(e);
    }

    /// Apply the server's ACK and feed its records to the receiver.
    /// Returns the number of downlink records carried.
    async fn apply_downlink(&mut self, downlink: Downlink) -> usize {
        let Downlink { batch, aad } = downlink;
        self.sender.on_ack(batch.ack_cum, &batch.sack);
        let Some(records) = split_records(&batch.blob) else {
            return 0;
        };
        let mut count = 0usize;
        for (seq, record) in records {
            if record.len() < 8 {
                return count;
            }
            let counter = u64::from_be_bytes(record[..8].try_into().unwrap());
            let Ok(plaintext) = self.carrier.open_record(&aad, counter, &record[8..]) else {
                log::debug!("carrier session: downlink record failed to decrypt");
                return count;
            };
            if plaintext.is_empty() {
                continue;
            }
            let flags = plaintext[0];
            let data = plaintext[1..].to_vec();
            if flags & FLAG_FIN != 0 {
                self.receiver.on_fin(seq);
            }
            if flags & FLAG_DATA != 0 {
                for chunk in self.receiver.feed(seq, data) {
                    if self.data_tx.send(chunk).await.is_err() {
                        return count;
                    }
                }
            }
            count += 1;
        }
        count
    }
}

// ---------------------------------------------------------------------------
// StreamRelay front-end
// ---------------------------------------------------------------------------

pub(crate) struct ClientStreamRelay {
    app_tx: mpsc::Sender<Vec<u8>>,
    data_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Ctrl>,
    error: Arc<std::sync::Mutex<Option<String>>>,
}

impl ClientStreamRelay {
    fn take_error(&self) -> Option<String> {
        self.error.lock().unwrap().take()
    }
}

#[async_trait]
impl StreamRelay for ClientStreamRelay {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(e) = self.take_error() {
            return Err(std::io::Error::other(e));
        }
        match self.data_rx.recv().await {
            Some(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            },
            None => Ok(0), // session ended: EOF
        }
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if let Some(e) = self.take_error() {
            return Err(std::io::Error::other(e));
        }
        self.app_tx
            .send(buf.to_vec())
            .await
            .map_err(|_| std::io::Error::other("tunnel session ended"))
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        let _ = self.ctrl_tx.send(Ctrl::Fin).await;
        Ok(())
    }
}
