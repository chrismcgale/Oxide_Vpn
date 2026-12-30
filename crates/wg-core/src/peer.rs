//! A single WireGuard peer: its boringtun state machine plus the endpoint we send to.
//!
//! The `Tunn` is not `Sync`, and boringtun mutates it on every encapsulate/decapsulate/
//! timer call, so it lives behind a `std::sync::Mutex`. We only ever hold that lock to
//! run one boringtun call into a stack buffer and copy the result out — never across an
//! `.await` — so a blocking mutex is correct and cheap here.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use ipnet::IpNet;
use oxide_daita::Shaper;

use crate::PublicKey;

pub struct Peer {
    /// boringtun session state for this peer.
    pub tunn: Mutex<Tunn>,

    /// The number of `tunn` in the peer table.
    pub index: u32,

    /// Where to send this peer's encrypted datagrams. For a client, this is the
    /// configured server endpoint. For a server, it starts `None` and is learned
    /// (and updated, for roaming) from the source address of received datagrams.
    pub endpoint: Mutex<Option<SocketAddr>>,

    /// CIDRs this peer may use as packet sources / that we route to it.
    pub allowed_ips: Vec<IpNet>,

    /// Static public key (safe to log; used for diagnostics).
    pub public_key: PublicKey,

    /// Per-peer DAITA shaper queue, created lazily when DAITA shaping is enabled. Each peer gets
    /// its own so a multi-peer engine (a server shaping toward every client — bidirectional 4A)
    /// drains each peer's real datagrams into cells sent to *that* peer's endpoint.
    pub shaper: OnceLock<Arc<Shaper>>,

    /// The peer before a PSK rotation, and when to forget it. It carries the traffic until this
    /// peer has a session with the new PSK. See [`Peer::succeed`].
    previous: Mutex<Option<(Arc<Peer>, Instant)>>,
    /// This peer's own session is confirmed by the far end.
    established: AtomicBool,
    /// This end started the last handshake, so it renews the session first.
    initiator: AtomicBool,
    /// The engine must send a handshake initiation. Without traffic on the new `Tunn`, boringtun
    /// does not start one.
    start_handshake: AtomicBool,
    /// Bytes (tx, rx) of the sessions that are forgotten.
    earlier_bytes: Mutex<(u64, u64)>,
}

impl Peer {
    pub fn new(
        tunn: Tunn,
        index: u32,
        endpoint: Option<SocketAddr>,
        allowed_ips: Vec<IpNet>,
        public_key: PublicKey,
    ) -> Self {
        Self {
            tunn: Mutex::new(tunn),
            index,
            endpoint: Mutex::new(endpoint),
            allowed_ips,
            public_key,
            shaper: OnceLock::new(),
            previous: Mutex::new(None),
            established: AtomicBool::new(false),
            initiator: AtomicBool::new(false),
            start_handshake: AtomicBool::new(false),
            earlier_bytes: Mutex::new((0, 0)),
        }
    }

    /// Make this new peer the successor of `old`, which has a different PSK. The old session
    /// stays in use until the new one is confirmed, for `overlap` at most. The two ends rotate at
    /// different times, so without this overlap no packet passes between the two moments.
    pub fn succeed(&self, old: &Arc<Peer>, overlap: Duration) {
        // If `old` has no session of its own yet, its predecessor is the one in use.
        let carrier = old.predecessor_in_use().unwrap_or_else(|| old.clone());
        let (_, tx, rx) = old.stats();
        let (_, carrier_tx, carrier_rx, _, _) = carrier.tunn.lock().unwrap().stats();
        *self.earlier_bytes.lock().unwrap() = (tx - carrier_tx as u64, rx - carrier_rx as u64);
        *self.previous.lock().unwrap() = Some((carrier, Instant::now() + overlap));
        // A server has no configured endpoint, only the learned one. Only the end with a
        // configured endpoint starts the handshake.
        let mut endpoint = self.endpoint.lock().unwrap();
        self.start_handshake
            .store(endpoint.is_some(), Ordering::Relaxed);
        *endpoint = endpoint.or(old.endpoint());
        if let Some(shaper) = old.shaper.get() {
            let _ = self.shaper.set(shaper.clone());
        }
    }

    /// The peer before the rotation, if it is not forgotten yet.
    pub fn previous(&self) -> Option<Arc<Peer>> {
        self.previous
            .lock()
            .unwrap()
            .as_ref()
            .map(|(p, _)| p.clone())
    }

    /// The previous peer, while this peer has no confirmed session.
    fn predecessor_in_use(&self) -> Option<Arc<Peer>> {
        if self.established.load(Ordering::Acquire) {
            return None;
        }
        self.previous()
    }

    /// The far end answered on this peer's own session: a handshake response or data.
    pub fn set_established(&self) {
        self.established.store(true, Ordering::Release);
    }

    /// Record which end started the handshake that just occurred.
    pub fn set_initiator(&self, initiator: bool) {
        self.initiator.store(initiator, Ordering::Relaxed);
    }

    /// An initiation that renews the session, if this end must send one now.
    ///
    /// WireGuard renews a session when the initiator sends on a session that is `after` old, and
    /// a keepalive is such a send. boringtun renews only after data. An idle tunnel then keeps
    /// one session until it expires, and the age of the handshake no longer shows that the far
    /// end answers. So do this for a peer with a persistent keepalive. The end that did not start
    /// the session waits a little longer, so that two ends do not start at the same moment. It
    /// cannot leave the work to the other end, which can have no keepalive (a server that started
    /// a handshake after a lost packet).
    pub fn renewal<'a>(&self, after: Duration, out: &'a mut [u8]) -> Option<&'a [u8]> {
        let after = match self.initiator.load(Ordering::Relaxed) {
            true => after,
            false => after + after / 12,
        };
        let mut tunn = self.tunn.lock().unwrap();
        tunn.persistent_keepalive()?;
        if tunn.time_since_last_handshake()? < after {
            return None;
        }
        // `Done` while an initiation is already on its way. boringtun sends it again.
        match tunn.format_handshake_initiation(out, false) {
            TunnResult::WriteToNetwork(d) => Some(d),
            _ => None,
        }
    }

    /// Forget the previous peer, and its session keys, when its time is over.
    pub fn expire_previous(&self) {
        let mut previous = self.previous.lock().unwrap();
        if let Some((old, _)) = previous.take_if(|(_, until)| *until <= Instant::now()) {
            let (_, tx, rx, _, _) = old.tunn.lock().unwrap().stats();
            let mut earlier = self.earlier_bytes.lock().unwrap();
            earlier.0 += tx as u64;
            earlier.1 += rx as u64;
        }
    }

    /// Whether the engine must start a handshake now. Returns `true` one time for each rotation.
    pub fn take_start_handshake(&self) -> bool {
        self.start_handshake.swap(false, Ordering::Relaxed)
    }

    /// Encrypt one packet from the TUN device with the session in use.
    pub fn encapsulate<'a>(&self, packet: &[u8], out: &'a mut [u8]) -> TunnResult<'a> {
        let carrier = self.predecessor_in_use();
        let peer = carrier.as_deref().unwrap_or(self);
        let mut tunn = peer.tunn.lock().unwrap();
        tunn.encapsulate(packet, out)
    }

    /// Time since the last handshake, and bytes (tx, rx), over a rotation.
    pub fn stats(&self) -> (Option<Duration>, u64, u64) {
        let (mut since, tx, rx, _, _) = self.tunn.lock().unwrap().stats();
        let (mut tx_total, mut rx_total) = *self.earlier_bytes.lock().unwrap();
        tx_total += tx as u64;
        rx_total += rx as u64;
        if let Some(old) = self.previous() {
            let (old_since, tx, rx, _, _) = old.tunn.lock().unwrap().stats();
            since = since.into_iter().chain(old_since).min();
            tx_total += tx as u64;
            rx_total += rx as u64;
        }
        (since, tx_total, rx_total)
    }

    /// This peer's shaper queue, creating it (with `cell_size`) on first use.
    pub fn shaper(&self, cell_size: usize, max_queue: usize) -> &Arc<Shaper> {
        self.shaper
            .get_or_init(|| Arc::new(Shaper::new(cell_size, max_queue)))
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        *self.endpoint.lock().unwrap()
    }

    /// Update the endpoint if it changed (roaming); returns true if it moved.
    pub fn set_endpoint(&self, addr: SocketAddr) -> bool {
        let mut ep = self.endpoint.lock().unwrap();
        if *ep != Some(addr) {
            *ep = Some(addr);
            true
        } else {
            false
        }
    }
}
