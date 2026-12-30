//! The data-plane engine: a WireGuard tunnel built on boringtun.
//!
//! Three tokio tasks share one `Arc<Shared<T>>`:
//!
//!   * **outbound** — read a plaintext IP packet from the TUN device, pick the peer
//!     by destination address (cryptokey routing), `encapsulate`, send the ciphertext
//!     over UDP to that peer's endpoint.
//!   * **inbound** — receive a UDP datagram, `decapsulate` it, and either write the
//!     decrypted inner packet to the TUN device (after a source-address anti-spoof
//!     check) or send handshake/cookie replies back out.
//!   * **timers** — every 250 ms call `update_timers` on each peer, which drives
//!     handshake retransmission, rekeying, and persistent keepalives.
//!
//! Peers live in a runtime-mutable [`PeerTable`] behind an `RwLock` so the control
//! plane can add/remove them on a live server (see [`EngineHandle`]).
//!
//! Two boringtun contracts we honour deliberately:
//!   1. `update_timers` MUST be called on a ticker or handshakes never retry.
//!   2. After `decapsulate` returns `WriteToNetwork`, we MUST keep calling
//!      `decapsulate(None, &[], buf)` until it returns `Done`, sending each datagram.
//!
//! `Tunn` is not `Sync` and is mutated by every call, so it lives behind a blocking
//! `std::sync::Mutex`. We only hold that lock to run one boringtun call into a stack
//! buffer and copy the bytes out — never across an `.await`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::StaticSecret;
use ipnet::IpNet;
use tokio::time::interval;
use tracing::{debug, trace, warn};

use oxide_common::{PublicKey, SecretKey, TunQueue};

use crate::daita::Daita;
use crate::peer::Peer;
use crate::probe;
use crate::table::{PeerId, PeerTable};
use crate::transport::Transport;
use oxide_daita::machine::Machine;

/// Max datagram/packet we buffer. Tunnel MTU is 1420; WireGuard adds ~32 bytes of
/// overhead. 2048 leaves comfortable headroom without being wasteful.
const MAX_PKT: usize = 2048;

/// Timer granularity. WireGuard's timers have second-level resolution; 250 ms keeps
/// handshake retransmit and keepalive latency low without busy-spinning.
const TIMER_TICK: Duration = Duration::from_millis(250);

/// The age at which the initiator renews a session (WireGuard's `REKEY_AFTER_TIME`).
const REKEY_AFTER: Duration = Duration::from_secs(120);

/// Parameters describing one peer, mapped from config by the caller.
#[derive(Clone)]
pub struct PeerParams {
    pub public_key: PublicKey,
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
}

fn private_static(key: &SecretKey) -> StaticSecret {
    StaticSecret::from(*key.as_bytes())
}

/// Bytes that WireGuard adds to a packet.
const WG_OVERHEAD: usize = 32;

/// The largest tunnel MTU whose encrypted packet fits in the receive buffer.
pub const MAX_MTU: usize = MAX_PKT - WG_OVERHEAD;

/// Handshake messages each second before cookies are necessary, for an engine that is not a
/// server.
const DEFAULT_HANDSHAKE_LIMIT: u64 = 100;

/// Probes that are examined each second. A client sends approximately 20 to each server.
const PROBE_LIMIT: u64 = 500;

impl PeerParams {
    /// Build engine peer parameters from a parsed config peer.
    pub fn from_config(p: &oxide_common::PeerConfig) -> Self {
        PeerParams {
            public_key: p.public_key,
            preshared_key: p.preshared_key.as_ref().map(|k| *k.as_bytes()),
            endpoint: p.endpoint,
            allowed_ips: p.allowed_ips.clone(),
            persistent_keepalive: p.persistent_keepalive,
        }
    }
}

struct Shared<T: TunQueue> {
    transport: Transport,
    tun: T,
    table: RwLock<PeerTable>,
    /// Number of `decapsulate` calls on a peer. A metric: at most one for each datagram.
    decap_probes: AtomicU64,
    /// DAITA cell counters (runtime observability that the defense is actually running).
    /// `daita_tx_real`/`daita_tx_cover` are the real vs. cover cells this engine *emitted*;
    /// cover is only produced on the shaping (client) side, so a framing-only server reads 0
    /// cover. `daita_rx_cover_dropped` is inbound cover cells dropped before boringtun.
    daita_tx_real: AtomicU64,
    daita_tx_cover: AtomicU64,
    daita_rx_cover_dropped: AtomicU64,
    /// Optional DAITA traffic shaping. When set, outbound datagrams are wrapped in
    /// fixed-size cells (and, on the shaping/client side, drained at a constant rate with
    /// cover traffic), and inbound cover cells are dropped before boringtun. See
    /// [`crate::daita`].
    daita: Option<Arc<Daita>>,
    /// [`REKEY_AFTER`], except in a test.
    rekey_after: Duration,
    /// Probes in the current second. The task that resets it must not hold `Shared`, which has
    /// the TUN device: it can outlive a `run` that is cancelled early.
    probes: Arc<AtomicU64>,
    /// Only a server answers probes.
    answer_probes: bool,
}

pub struct Engine<T: TunQueue> {
    shared: Arc<Shared<T>>,
}

/// Aborts a set of spawned tasks when dropped — including when the owning future is
/// cancelled. Ensures `Engine::run`'s tasks (and the `Arc<Shared>` / TUN device they hold)
/// don't outlive a tunnel a supervisor tore down.
struct AbortGuard(Vec<tokio::task::AbortHandle>);

impl Drop for AbortGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// What one inbound datagram gives.
struct Decapsulated {
    /// Datagrams to send back to the peer.
    to_network: Vec<Vec<u8>>,
    /// The inner packet, if the datagram carried one with a permitted source.
    to_tun: Option<Vec<u8>>,
}

/// Length of a WireGuard cookie reply.
const COOKIE_REPLY_LEN: usize = 64;

/// How long the old session stays usable after a PSK rotation. The far end rotates on its next
/// control-plane poll (15 s by default), and WireGuard retries a handshake every 5 s. WireGuard
/// refuses a key after 180 s and starts a new handshake at 120 s, so 60 s stays inside its limit.
pub const PSK_OVERLAP: Duration = Duration::from_secs(60);

/// A peer is counted as "active" if it completed a handshake within this window.
/// WireGuard rekeys about every 2 minutes, so 3 minutes catches live sessions
/// without counting long-idle ones.
const ACTIVE_WINDOW: Duration = Duration::from_secs(180);

/// A snapshot of engine load/throughput, for the control plane (server selection) and
/// the client agent/TUI (live status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineStats {
    pub total_peers: usize,
    pub active_peers: usize,
    /// Total bytes encrypted and sent to peers.
    pub tx_bytes: u64,
    /// Total bytes received and decrypted from peers.
    pub rx_bytes: u64,
    /// Seconds since the **freshest** completed handshake across all peers, or `None` if no
    /// peer has ever handshaked. Used by the client's liveness watchdog: a growing age past
    /// the rekey window means the link is dead (server gone / network changed).
    pub handshake_age_secs: Option<u64>,
    /// DAITA cells emitted: real (carrying a datagram) vs. cover (idle-slot filler). Cover is
    /// only generated on the shaping (client) side; a framing-only server reports 0 cover.
    pub daita_tx_real: u64,
    pub daita_tx_cover: u64,
    /// Inbound DAITA cover cells dropped before boringtun (how much cover this engine absorbed).
    pub daita_rx_cover_dropped: u64,
    /// Per-candidate `decapsulate` probes made by the inbound demux (efficiency: probes per
    /// packet — ~1 in steady state thanks to the receiver-index cache).
    pub decap_probes: u64,
    /// Undecodable inbound datagrams dropped by the stealth (obfs) layer — scans/probes/junk.
    pub obfs_decode_failures: u64,
    /// Unauthenticated Initials spliced to the decoy backend (active-probe deflections, server-side).
    pub decoy_forwards: u64,
}

/// A cheap, cloneable handle for mutating a running engine's peer set. The control
/// plane loop on the server uses this to reconcile peers as devices come and go.
pub struct EngineHandle<T: TunQueue> {
    shared: Arc<Shared<T>>,
}

/// A handle that does not keep the engine alive.
///
/// An [`EngineHandle`] keeps the TUN device open, so a new engine cannot use the same interface
/// while one exists. A holder that lives longer than one connection, such as a status display,
/// must use this type.
pub struct WeakEngineHandle<T: TunQueue> {
    shared: Weak<Shared<T>>,
}

impl<T: TunQueue> WeakEngineHandle<T> {
    /// The statistics, or `None` if the engine is gone.
    pub fn stats(&self) -> Option<EngineStats> {
        let shared = self.shared.upgrade()?;
        Some(EngineHandle { shared }.stats())
    }
}

// Hand-written so cloning a handle doesn't require `T: Clone` (it's just an `Arc` bump).
impl<T: TunQueue> Clone for EngineHandle<T> {
    fn clone(&self) -> Self {
        EngineHandle {
            shared: self.shared.clone(),
        }
    }
}

impl<T: TunQueue> Engine<T> {
    /// Build an engine from key material and an initial peer set.
    /// `transport` is plain UDP or the obfuscated ("stealth") transport.
    pub fn build(
        private_key: &SecretKey,
        peers: Vec<PeerParams>,
        transport: Transport,
        tun: T,
    ) -> Self {
        Self::from_table(
            PeerTable::new(private_static(private_key), DEFAULT_HANDSHAKE_LIMIT),
            peers,
            transport,
            tun,
        )
    }

    /// Build a server engine. `handshake_limit` is the number of handshake messages each second,
    /// from all sources, before a sender must prove its address with a cookie.
    pub fn build_server(
        private_key: &SecretKey,
        peers: Vec<PeerParams>,
        transport: Transport,
        tun: T,
        handshake_limit: u64,
    ) -> Self {
        let table = PeerTable::new(private_static(private_key), handshake_limit);
        let mut engine = Self::from_table(table, peers, transport, tun);
        Arc::get_mut(&mut engine.shared)
            .expect("a new engine has one owner")
            .answer_probes = true;
        engine
    }

    fn from_table(
        mut table: PeerTable,
        peers: Vec<PeerParams>,
        transport: Transport,
        tun: T,
    ) -> Self {
        for p in peers {
            table.add(p);
        }
        Engine {
            shared: Arc::new(Shared {
                transport,
                tun,
                table: RwLock::new(table),
                decap_probes: AtomicU64::new(0),
                daita_tx_real: AtomicU64::new(0),
                daita_tx_cover: AtomicU64::new(0),
                daita_rx_cover_dropped: AtomicU64::new(0),
                daita: None,
                rekey_after: REKEY_AFTER,
                probes: Arc::default(),
                answer_probes: false,
            }),
        }
    }

    /// Enable DAITA traffic shaping on this engine. Must be called before [`Self::run`] or
    /// [`Self::handle`] (while the engine still uniquely owns its shared state). Use
    /// [`Daita::shaping`]/[`Daita::client`] on the client to shape egress at a constant
    /// rate with cover traffic, and [`Daita::framing`]/[`Daita::server`] on the peer that
    /// only needs to speak the cell framing. DAITA requires a stealth transport (the cells
    /// ride inside the obfs frame).
    pub fn with_daita(mut self, daita: Daita) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("with_daita must be called before handle()/run()")
            .daita = Some(Arc::new(daita));
        self
    }

    /// Renew sessions at a different age, so that a test does not wait two minutes. Call it
    /// before [`Self::handle`] and [`Self::run`].
    pub fn with_rekey_after(mut self, age: Duration) -> Self {
        Arc::get_mut(&mut self.shared)
            .expect("with_rekey_after must be called before handle()/run()")
            .rekey_after = age;
        self
    }

    /// A handle for adding/removing peers while the engine runs.
    pub fn handle(&self) -> EngineHandle<T> {
        EngineHandle {
            shared: self.shared.clone(),
        }
    }

    /// Run the three data-plane tasks until one of them fails, this future is dropped
    /// (e.g. a supervisor tearing the tunnel down on link death), or `.await` returns.
    ///
    /// All spawned tasks are registered with an [`AbortGuard`] so they are cancelled the
    /// moment `run` ends **or is cancelled** — otherwise they keep holding `Arc<Shared>`
    /// (and the TUN device with it) after the tunnel is gone, which both leaks the tasks
    /// and stops the interface from being recreated on reconnect (`EBUSY`).
    pub async fn run(self) -> std::io::Result<()> {
        let shared = self.shared;
        let mut aborts: Vec<tokio::task::AbortHandle> = Vec::new();

        // The handshake limit is for one second.
        let limiter = shared.table.read().unwrap().rate_limiter();
        let probes = shared.probes.clone();
        aborts.push(
            tokio::spawn(async move {
                let mut tick = interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    limiter.reset_count();
                    probes.store(0, Ordering::Relaxed);
                }
            })
            .abort_handle(),
        );

        // Proactively initiate handshakes toward any peer we have an endpoint for
        // (i.e. the client dialing its server) so the tunnel comes up before user
        // traffic and keepalives start flowing.
        Self::init_handshakes(&shared).await;

        // If DAITA shaping is on (client), drive the constant-rate cell stream: one cell
        // per slot, cover when idle.
        if let Some(daita) = shared.daita.clone() {
            if daita.shape_egress {
                aborts.push(tokio::spawn(Self::shaper_loop(shared.clone(), daita)).abort_handle());
            }
        }

        let out = tokio::spawn(Self::outbound_loop(shared.clone()));
        let inb = tokio::spawn(Self::inbound_loop(shared.clone()));
        let tim = tokio::spawn(Self::timer_loop(shared.clone()));
        aborts.push(out.abort_handle());
        aborts.push(inb.abort_handle());
        aborts.push(tim.abort_handle());
        let _guard = AbortGuard(aborts);

        let res = tokio::select! {
            r = out => r,
            r = inb => r,
            r = tim => r,
        };
        // `_guard` drops here (or when this future is cancelled), aborting every task and
        // releasing `Shared` — and the TUN device — promptly.
        match res {
            Ok(inner) => inner,
            Err(join) => Err(std::io::Error::other(join)),
        }
    }

    async fn init_handshakes(shared: &Arc<Shared<T>>) {
        let peers = shared.table.read().unwrap().snapshot();
        for (id, peer) in peers {
            let Some(endpoint) = peer.endpoint() else {
                continue;
            };
            // Encapsulating an empty packet with no live session yields a handshake
            // initiation; there's nothing to queue, so this just kicks the handshake.
            let datagram = {
                let mut buf = [0u8; MAX_PKT];
                let mut tunn = peer.tunn.lock().unwrap();
                match tunn.encapsulate(&[], &mut buf) {
                    TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
                    _ => None,
                }
            };
            if let Some(d) = datagram {
                debug!(peer = %PublicKey(id).to_base64(), %endpoint, "initiating handshake");
                let _ = Self::send_egress(shared, &peer, d, endpoint).await;
            }
        }
    }

    /// Send one WireGuard datagram toward `peer`, applying DAITA if enabled:
    ///   * shaping: enqueue on *this peer's* shaper (`endpoint` is ignored; the shaper task
    ///     drains the queue to the peer's endpoint at the paced rate). Per-peer so a server
    ///     shaping toward many clients routes each client's data to that client;
    ///   * framing: wrap as a fixed-size real cell and send now;
    ///   * no DAITA: send the raw datagram.
    async fn send_egress(
        shared: &Arc<Shared<T>>,
        peer: &Peer,
        datagram: Vec<u8>,
        endpoint: SocketAddr,
    ) -> std::io::Result<()> {
        match shared.daita.as_deref() {
            Some(d) if d.shape_egress => {
                if !peer.shaper(d.cell_size, d.max_queue).enqueue(datagram) {
                    trace!("daita: outbound datagram dropped (queue full or oversized)");
                }
                Ok(())
            }
            Some(d) => match oxide_daita::frame_real(&datagram, d.cell_size) {
                Some(cell) => {
                    shared.daita_tx_real.fetch_add(1, Ordering::Relaxed);
                    shared.transport.send_to(&cell, endpoint).await.map(|_| ())
                }
                None => {
                    trace!("daita: datagram too large for a cell; dropping");
                    Ok(())
                }
            },
            None => shared
                .transport
                .send_to(&datagram, endpoint)
                .await
                .map(|_| ()),
        }
    }

    /// The DAITA shaper task: for **every** peer we have an endpoint for, emit exactly one
    /// cell per that peer's paced slot — a queued real datagram if any, else a cover cell —
    /// to that peer's endpoint. On a client this shapes the single server flow; on a **server**
    /// it shapes toward every connected client, so both directions carry a constant-rate,
    /// constant-size, contentless stream (bidirectional cover, 4A).
    ///
    /// Each peer drives its own clone of the pacing state machine (`daita.machine` is the
    /// template) so their cadences — and, under the adaptive machine, their active/idle
    /// phases — are independent. Pacers are created when a peer first has an endpoint and
    /// pruned when it goes away.
    async fn shaper_loop(shared: Arc<Shared<T>>, daita: Arc<Daita>) {
        // Only spawned when `shape_egress`, so `machine` is always `Some` here; it's the
        // template each peer clones. Constant-rate is a single `Constant` state, adaptive a
        // multi-state machine.
        let Some(template) = daita.machine.as_ref() else {
            return;
        };
        // Per-peer pacing state: the peer's machine clone plus its next-fire deadline.
        let mut pacers: HashMap<PeerId, (Machine, tokio::time::Instant)> = HashMap::new();
        // Fallback poll cadence while no peer has an endpoint yet (nothing to pace).
        const IDLE_POLL: Duration = Duration::from_millis(5);
        loop {
            let now = tokio::time::Instant::now();
            // Seed a pacer for any peer that now has an endpoint; forget peers that are gone.
            let mut present: HashMap<PeerId, Arc<Peer>> = HashMap::new();
            for (id, peer) in shared.table.read().unwrap().snapshot() {
                if peer.endpoint().is_some() {
                    pacers.entry(id).or_insert_with(|| (template.clone(), now));
                    present.insert(id, peer);
                }
            }
            pacers.retain(|id, _| present.contains_key(id));

            // Fire every peer whose slot is due; track the soonest deadline to sleep until.
            let mut next_deadline: Option<tokio::time::Instant> = None;
            for (id, (machine, fire_at)) in pacers.iter_mut() {
                if *fire_at <= now {
                    let peer = &present[id];
                    let Some(ep) = peer.endpoint() else { continue };
                    let cell = peer.shaper(daita.cell_size, daita.max_queue).next_cell();
                    // Classify by the emitted cell's tag byte (race-free vs. inspecting the
                    // queue): real if a datagram was drained, else a cover cell filled the slot.
                    let was_real = cell.first() == Some(&oxide_daita::REAL);
                    if was_real {
                        shared.daita_tx_real.fetch_add(1, Ordering::Relaxed);
                    } else {
                        shared.daita_tx_cover.fetch_add(1, Ordering::Relaxed);
                    }
                    let _ = shared.transport.send_to(&cell, ep).await;
                    // Count from the planned time, not from `now`: the timer always wakes a little
                    // late, and those errors would add up to a lower rate. After a long stop,
                    // continue from `now` and send no burst.
                    *fire_at = (*fire_at + machine.next_delay(was_real)).max(now);
                }
                next_deadline = Some(match next_deadline {
                    Some(d) => d.min(*fire_at),
                    None => *fire_at,
                });
            }

            tokio::time::sleep_until(next_deadline.unwrap_or_else(|| now + IDLE_POLL)).await;
        }
    }

    async fn outbound_loop(shared: Arc<Shared<T>>) -> std::io::Result<()> {
        let mut buf = [0u8; MAX_PKT];
        loop {
            let n = shared.tun.recv(&mut buf).await?;
            if n == 0 {
                continue;
            }
            let packet = &buf[..n];

            let Some(dst) = Tunn::dst_address(packet) else {
                trace!("dropping non-IP / short packet from tun");
                continue;
            };
            let Some(peer) = shared.table.read().unwrap().route(dst) else {
                trace!(%dst, "no peer owns destination; dropping");
                continue;
            };

            let (datagram, endpoint) = {
                // boringtun stops the program if this buffer is too small.
                let mut out = [0u8; MAX_PKT + WG_OVERHEAD];
                match peer.encapsulate(packet, &mut out) {
                    TunnResult::WriteToNetwork(d) => (Some(d.to_vec()), peer.endpoint()),
                    TunnResult::Done => (None, None),
                    TunnResult::Err(e) => {
                        warn!(?e, "encapsulate error");
                        (None, None)
                    }
                    _ => (None, None),
                }
            };

            match (datagram, endpoint) {
                (Some(d), Some(ep)) => {
                    // A send failure (transient EPERM from a firewall reload, ENOBUFS, a
                    // route flap) must drop this one packet, NOT tear down the data plane —
                    // the other loops already tolerate it, and the tunnel should ride
                    // through blips (esp. under the kill switch / reconnect).
                    if let Err(e) = Self::send_egress(&shared, &peer, d, ep).await {
                        debug!(?e, "outbound send failed; dropping packet");
                    }
                }
                (Some(_), None) => {
                    trace!("have datagram but no endpoint yet; dropping");
                }
                _ => {}
            }
        }
    }

    async fn inbound_loop(shared: Arc<Shared<T>>) -> std::io::Result<()> {
        let mut buf = [0u8; MAX_PKT];
        loop {
            let (n, src) = shared.transport.recv_from(&mut buf).await?;
            // Under DAITA, each datagram is a cell: unwrap a real WireGuard datagram, or
            // drop a cover cell (and any malformed cell) before boringtun ever sees it.
            let datagram = match shared.daita.as_deref() {
                Some(_) => match oxide_daita::parse(&buf[..n]) {
                    Some(oxide_daita::Cell::Real(wg)) => wg,
                    Some(oxide_daita::Cell::Cover) => {
                        shared
                            .daita_rx_cover_dropped
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    None => continue,
                },
                None => buf[..n].to_vec(),
            };
            Self::handle_incoming(&shared, datagram, src).await;
        }
    }

    /// Find the peer that owns a datagram and act on the result.
    ///
    /// The owner is in the datagram: the public key in an initiation, and our own session index
    /// in the other messages. So the cost does not depend on the number of peers. Only a message
    /// with a valid key changes the endpoint of its peer. boringtun reports success also for an
    /// empty datagram and for a cookie, and those must not.
    async fn handle_incoming(shared: &Arc<Shared<T>>, datagram: Vec<u8>, src: SocketAddr) {
        // Longer than an initiation, with its type: a probe, or junk.
        if datagram.len() >= probe::MIN_PROBE_LEN && datagram[..4] == [1, 0, 0, 0] {
            if shared.answer_probes {
                let budget = || shared.probes.fetch_add(1, Ordering::Relaxed) < PROBE_LIMIT;
                let answer = shared
                    .table
                    .read()
                    .unwrap()
                    .answer_probe(src.ip(), &datagram, budget);
                if let Some(answer) = answer {
                    Self::send_unshaped(shared, &answer, src).await;
                }
            }
            return;
        }
        let limiter = shared.table.read().unwrap().rate_limiter();
        let mut cookie = [0u8; COOKIE_REPLY_LEN];
        // Checks the length, the type and the first MAC, and counts a handshake message once.
        let packet = match limiter.verify_packet(Some(src.ip()), &datagram, &mut cookie) {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(reply)) => {
                Self::send_unshaped(shared, reply, src).await;
                return;
            }
            Err(_) => return,
        };
        let owner = {
            let table = shared.table.read().unwrap();
            match &packet {
                Packet::HandshakeInit(p) => table.by_initiation(p),
                Packet::HandshakeResponse(p) => table.by_receiver_index(p.receiver_idx),
                Packet::PacketCookieReply(p) => table.by_receiver_index(p.receiver_idx),
                Packet::PacketData(p) => table.by_receiver_index(p.receiver_idx),
            }
        };
        let Some((id, peer)) = owner else {
            trace!(%src, "no peer owns the datagram; dropping");
            return;
        };
        shared.decap_probes.fetch_add(1, Ordering::Relaxed);
        let Some(Decapsulated { to_network, to_tun }) =
            Self::decapsulate(shared, id, &peer, &packet, &datagram, src)
        else {
            return;
        };
        match packet {
            Packet::HandshakeResponse(_) => peer.set_initiator(true),
            Packet::HandshakeInit(_) => peer.set_initiator(false),
            _ => {}
        }
        match packet {
            // A cookie comes from a person who knows the server's public key, which is not a
            // secret.
            Packet::PacketCookieReply(_) => return,
            // After a restart or a PSK rotation, boringtun does not know the time of the last
            // initiation, so a recorded one is valid again. Answer it, but wait for a message on
            // the new session before the endpoint moves. A client sends one immediately.
            Packet::HandshakeInit(_) if peer.endpoint() != Some(src) => {
                for d in to_network {
                    Self::send_unshaped(shared, &d, src).await;
                }
                return;
            }
            _ => {}
        }
        if peer.set_endpoint(src) {
            debug!(peer = %PublicKey(id).to_base64(), %src, "learned/updated peer endpoint");
        }
        for d in to_network {
            let _ = Self::send_egress(shared, &peer, d, src).await;
        }
        if let Some(pkt) = to_tun {
            if let Err(e) = shared.tun.send(&pkt).await {
                warn!(?e, "tun write failed");
            }
        }
    }

    /// Send one datagram to an address that is not the endpoint of a peer, so it cannot go through
    /// the queue of one.
    async fn send_unshaped(shared: &Shared<T>, datagram: &[u8], to: SocketAddr) {
        let cell = match shared.daita.as_deref() {
            Some(d) => oxide_daita::frame_real(datagram, d.cell_size),
            None => Some(datagram.to_vec()),
        };
        if let Some(cell) = cell {
            let _ = shared.transport.send_to(&cell, to).await;
        }
    }

    /// Decrypt one datagram with the sessions of `peer`. Returns `None` if the datagram is
    /// not from this peer.
    fn decapsulate(
        shared: &Shared<T>,
        id: PeerId,
        peer: &Peer,
        packet: &Packet<'_>,
        datagram: &[u8],
        src: SocketAddr,
    ) -> Option<Decapsulated> {
        let first = Self::decapsulate_with(shared, id, &peer.tunn, datagram, src);
        if first.is_some() {
            // An initiation does not show that the far end has the new PSK. A response or data
            // does.
            if matches!(packet, Packet::HandshakeResponse(_) | Packet::PacketData(_)) {
                peer.set_established();
            }
            return first;
        }
        // During a PSK rotation, the far end can still send data on the old session.
        if !matches!(packet, Packet::PacketData(_)) {
            return None;
        }
        let previous = peer.previous()?;
        Self::decapsulate_with(shared, id, &previous.tunn, datagram, src)
    }

    fn decapsulate_with(
        shared: &Shared<T>,
        id: PeerId,
        tunn: &Mutex<Tunn>,
        datagram: &[u8],
        src: SocketAddr,
    ) -> Option<Decapsulated> {
        // Collect boringtun's outputs while holding the lock; the caller acts after it is
        // released (we must not .await while the Tunn mutex is held).
        let mut to_network: Vec<Vec<u8>> = Vec::new();
        let mut to_tun: Option<Vec<u8>> = None;
        let mut tunn = tunn.lock().unwrap();
        let mut buf = [0u8; MAX_PKT];
        let mut accept = |pkt: &[u8], addr: IpAddr| {
            if shared.table.read().unwrap().source_ok(addr, &id) {
                to_tun = Some(pkt.to_vec());
            } else {
                warn!(%addr, "inbound source not in allowed_ips; dropping");
            }
        };
        match tunn.decapsulate(Some(src.ip()), datagram, &mut buf) {
            TunnResult::Done => {}
            TunnResult::Err(_) => return None,
            TunnResult::WriteToNetwork(d) => {
                to_network.push(d.to_vec());
                // Drain any further queued datagrams (handshake follow-ups).
                loop {
                    let mut b2 = [0u8; MAX_PKT + WG_OVERHEAD];
                    match tunn.decapsulate(None, &[], &mut b2) {
                        TunnResult::WriteToNetwork(d2) => to_network.push(d2.to_vec()),
                        _ => break,
                    }
                }
            }
            TunnResult::WriteToTunnelV4(pkt, addr) => accept(pkt, addr.into()),
            TunnResult::WriteToTunnelV6(pkt, addr) => accept(pkt, addr.into()),
        }
        Some(Decapsulated { to_network, to_tun })
    }

    async fn timer_loop(shared: Arc<Shared<T>>) -> std::io::Result<()> {
        let mut tick = interval(TIMER_TICK);
        loop {
            tick.tick().await;
            let peers = shared.table.read().unwrap().snapshot();
            for (_id, peer) in peers {
                peer.expire_previous();
                let datagram = {
                    let mut buf = [0u8; MAX_PKT];
                    let mut tunn = peer.tunn.lock().unwrap();
                    let result = if peer.take_start_handshake() {
                        tunn.format_handshake_initiation(&mut buf, false)
                    } else {
                        tunn.update_timers(&mut buf)
                    };
                    match result {
                        TunnResult::WriteToNetwork(d) => Some(d.to_vec()),
                        TunnResult::Err(e) => {
                            debug!(?e, "timer tick error (likely connection reset)");
                            None
                        }
                        _ => None,
                    }
                };
                let datagram = datagram.or_else(|| {
                    let mut buf = [0u8; MAX_PKT];
                    let renewal = peer.renewal(shared.rekey_after, &mut buf);
                    renewal.map(<[u8]>::to_vec)
                });
                if let Some(d) = datagram {
                    if let Some(ep) = peer.endpoint() {
                        let _ = Self::send_egress(&shared, &peer, d, ep).await;
                    }
                }
            }
        }
    }
}

impl<T: TunQueue> EngineHandle<T> {
    pub fn downgrade(&self) -> WeakEngineHandle<T> {
        WeakEngineHandle {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Add a peer (no-op if its public key is already present).
    pub fn add_peer(&self, params: PeerParams) {
        self.shared.table.write().unwrap().add(params);
    }

    /// Remove a peer by public key.
    pub fn remove_peer(&self, public_key: &PublicKey) {
        self.shared.table.write().unwrap().remove(&public_key.0);
    }

    /// Rotate a peer to the PSK in `params`, with no break in the traffic.
    ///
    /// boringtun fixes the PSK at `Tunn::new`, so a rotation needs a new `Tunn` and a new
    /// handshake, and that handshake succeeds only when both ends have the new PSK. The old
    /// session carries the traffic until then, for [`PSK_OVERLAP`] at most. The two ends can
    /// rotate in any order.
    pub fn rotate_psk(&self, params: PeerParams) {
        self.rotate_psk_with_overlap(params, PSK_OVERLAP);
    }

    /// [`EngineHandle::rotate_psk`] with a different overlap.
    pub fn rotate_psk_with_overlap(&self, params: PeerParams, overlap: Duration) {
        self.shared.table.write().unwrap().rotate(params, overlap);
    }

    /// Replace a peer and drop its old session and keys immediately. No packet passes until a new
    /// handshake completes. For a new PSK on a live tunnel, use [`EngineHandle::rotate_psk`].
    pub fn replace_peer(&self, params: PeerParams) {
        let mut table = self.shared.table.write().unwrap();
        table.remove(&params.public_key.0);
        table.add(params);
    }

    /// Number of `decapsulate` calls on a peer since the engine started.
    #[cfg(any(test, feature = "test-util"))]
    pub fn decap_probes(&self) -> u64 {
        self.shared.decap_probes.load(Ordering::Relaxed)
    }

    /// Current load and throughput: peer counts plus total bytes tx/rx across peers.
    pub fn stats(&self) -> EngineStats {
        let transport_stats = self.shared.transport.counters();
        let peers = self.shared.table.read().unwrap().snapshot();
        let total_peers = peers.len();
        let mut active_peers = 0;
        let mut tx_bytes = 0u64;
        let mut rx_bytes = 0u64;
        let mut handshake_age_secs: Option<u64> = None;
        for (_, p) in &peers {
            let (since, tx, rx) = p.stats();
            if let Some(d) = since {
                if d < ACTIVE_WINDOW {
                    active_peers += 1;
                }
                // Track the freshest handshake across peers (smallest age).
                let secs = d.as_secs();
                handshake_age_secs = Some(handshake_age_secs.map_or(secs, |m| m.min(secs)));
            }
            tx_bytes += tx;
            rx_bytes += rx;
        }
        EngineStats {
            total_peers,
            active_peers,
            tx_bytes,
            rx_bytes,
            handshake_age_secs,
            daita_tx_real: self.shared.daita_tx_real.load(Ordering::Relaxed),
            daita_tx_cover: self.shared.daita_tx_cover.load(Ordering::Relaxed),
            daita_rx_cover_dropped: self.shared.daita_rx_cover_dropped.load(Ordering::Relaxed),
            decap_probes: self.shared.decap_probes.load(Ordering::Relaxed),
            obfs_decode_failures: transport_stats.obfs_decode_failures,
            decoy_forwards: transport_stats.decoy_forwards,
        }
    }

    /// Reconcile the peer set to exactly `desired`: add newcomers, remove absentees,
    /// and leave existing peers (and their live sessions) untouched.
    pub fn reconcile(&self, desired: Vec<PeerParams>) {
        let desired_ids: std::collections::HashSet<PeerId> =
            desired.iter().map(|p| p.public_key.0).collect();

        let current = self.shared.table.read().unwrap().ids();
        for id in current {
            if !desired_ids.contains(&id) {
                self.remove_peer(&PublicKey(id));
            }
        }
        for p in desired {
            // A device that left this server and came back between two polls can have a new
            // tunnel IP. `add` ignores a known key, so replace the peer or its packets fail
            // the source check.
            let moved = self
                .shared
                .table
                .read()
                .unwrap()
                .get(&p.public_key.0)
                .is_some_and(|peer| peer.allowed_ips != p.allowed_ips);
            if moved {
                self.replace_peer(p);
            } else {
                self.shared.table.write().unwrap().add(p);
            }
        }
    }
}
