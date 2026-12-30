//! Runtime-mutable peer table, keyed by public key.
//!
//! The control plane (M2) adds and removes peers on a live server as devices register
//! and expire, so peers can't be a fixed `Vec` built once at startup. Peers are keyed
//! by their public key — a stable identity that survives other peers being removed
//! (unlike a positional index). The engine holds this behind an `RwLock`: reads (every
//! packet) take the lock only long enough to clone the relevant `Arc<Peer>`; writes
//! (rare reconciles) take it exclusively.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HandshakeInit, Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey as XPublicKey, StaticSecret};

use crate::peer::Peer;
use crate::probe;
use crate::router::AllowedIps;
use crate::PeerParams;

/// Stable per-peer identity: the raw 32-byte public key.
pub type PeerId = [u8; 32];

pub struct PeerTable {
    static_private: StaticSecret,
    static_public: XPublicKey,
    /// The number for the next `Tunn`. See [`PeerTable::take_index`].
    next_index: u32,
    peers: HashMap<PeerId, Arc<Peer>>,
    /// The number of each `Tunn` -> its peer. During a PSK rotation a peer has two.
    by_index: HashMap<u32, PeerId>,
    router: AllowedIps<PeerId>,
    /// Counts the handshake messages of all peers. The engine asks it one time for each message
    /// and calls `reset_count` each second.
    rate_limiter: Arc<RateLimiter>,
    /// A limiter with no limit for each `Tunn`. The engine has already counted the message.
    no_limit: Arc<RateLimiter>,
    /// A limiter that always says "under load", to check the first MAC of a probe and to make
    /// its answer. See [`PeerTable::answer_probe`].
    probe_limiter: Arc<RateLimiter>,
}

/// boringtun gives a `Tunn` 256 session indices: its number in the upper 24 bits, and a counter.
const INDEX_BITS: u32 = 24;

impl PeerTable {
    /// `handshake_limit` is the number of handshake messages each second before a sender must
    /// prove its address with a cookie.
    pub fn new(static_private: StaticSecret, handshake_limit: u64) -> Self {
        let static_public = XPublicKey::from(&static_private);
        PeerTable {
            rate_limiter: Arc::new(RateLimiter::new(&static_public, handshake_limit)),
            no_limit: Arc::new(RateLimiter::new(&static_public, u64::MAX)),
            probe_limiter: Arc::new(RateLimiter::new(&static_public, 0)),
            static_private,
            static_public,
            next_index: 0,
            peers: HashMap::new(),
            by_index: HashMap::new(),
            router: AllowedIps::new(),
        }
    }

    pub fn rate_limiter(&self) -> Arc<RateLimiter> {
        self.rate_limiter.clone()
    }

    /// The answer to a probe (see [`crate::probe`]), with the length of the probe. `None` if the
    /// datagram is not a probe for this server.
    ///
    /// `budget` limits the key operations. It is asked only for a sender that knows our key.
    pub fn answer_probe(
        &self,
        src: IpAddr,
        datagram: &[u8],
        budget: impl FnOnce() -> bool,
    ) -> Option<Vec<u8>> {
        let initiation = datagram.get(..probe::INITIATION_LEN)?;
        // Checks the first MAC, so only a sender that knows our public key gets more work.
        let mut reply = [0u8; 64];
        let result = self
            .probe_limiter
            .verify_packet(Some(src), initiation, &mut reply);
        let Err(TunnResult::WriteToNetwork(reply)) = result else {
            return None;
        };
        if !budget() {
            return None;
        }
        let Packet::HandshakeInit(packet) = Tunn::parse_incoming_packet(initiation).ok()? else {
            return None;
        };
        let half = parse_handshake_anon(&self.static_private, &self.static_public, &packet);
        if half.ok()?.peer_static_public != probe::probe_public().to_bytes() {
            return None;
        }
        let mut answer = reply.to_vec();
        answer.resize(datagram.len(), 0);
        Some(answer)
    }

    /// A number that no live `Tunn` has.
    fn take_index(&mut self) -> u32 {
        loop {
            let index = self.next_index;
            self.next_index = (index + 1) % (1 << INDEX_BITS);
            if !self.by_index.contains_key(&index) {
                return index;
            }
        }
    }

    /// The peer that owns the receiver index in a handshake response, a cookie reply or a data
    /// message.
    pub fn by_receiver_index(&self, receiver_index: u32) -> Option<(PeerId, Arc<Peer>)> {
        let id = *self.by_index.get(&(receiver_index >> 8))?;
        Some((id, self.get(&id)?))
    }

    /// The peer whose public key is in a handshake initiation.
    pub fn by_initiation(&self, initiation: &HandshakeInit) -> Option<(PeerId, Arc<Peer>)> {
        let half = parse_handshake_anon(&self.static_private, &self.static_public, initiation);
        let id = half.ok()?.peer_static_public;
        Some((id, self.get(&id)?))
    }

    /// Add a peer. No-op if one with the same public key already exists (so a
    /// reconcile leaves live sessions untouched).
    pub fn add(&mut self, p: PeerParams) {
        let id = p.public_key.0;
        if self.peers.contains_key(&id) {
            return;
        }
        let peer_public = XPublicKey::from(id);
        let index = self.take_index();
        let tunn = Tunn::new(
            self.static_private.clone(),
            peer_public,
            p.preshared_key,
            p.persistent_keepalive,
            index,
            Some(self.no_limit.clone()),
        );
        self.by_index.insert(index, id);
        for net in &p.allowed_ips {
            self.router.insert(*net, id);
        }
        self.peers.insert(
            id,
            Arc::new(Peer::new(
                tunn,
                index,
                p.endpoint,
                p.allowed_ips,
                p.public_key,
            )),
        );
    }

    /// Replace a peer's `Tunn` for a new PSK, and keep the old session for `overlap`. A peer that
    /// is not in the table is added.
    pub fn rotate(&mut self, p: PeerParams, overlap: Duration) {
        let id = p.public_key.0;
        let old = self.get(&id);
        self.remove(&id);
        self.add(p);
        if let (Some(old), Some(new)) = (old, self.get(&id)) {
            new.succeed(&old, overlap);
            // The far end still sends data to the previous session.
            if let Some(previous) = new.previous() {
                self.by_index.insert(previous.index, id);
            }
        }
    }

    /// Remove a peer and its routes. Its `Tunn` (and session keys) drop here.
    pub fn remove(&mut self, id: &PeerId) {
        if self.peers.remove(id).is_some() {
            self.router.retain_not(*id);
            self.by_index.retain(|_, owner| owner != id);
        }
    }

    /// Peer owning `dst` by longest-prefix match (outbound routing).
    pub fn route(&self, dst: IpAddr) -> Option<Arc<Peer>> {
        self.router
            .lookup(dst)
            .and_then(|id| self.peers.get(&id).cloned())
    }

    /// True if `addr` is a permitted source for the peer identified by `id`.
    pub fn source_ok(&self, addr: IpAddr, id: &PeerId) -> bool {
        self.router.is_allowed_for(addr, *id)
    }

    pub fn get(&self, id: &PeerId) -> Option<Arc<Peer>> {
        self.peers.get(id).cloned()
    }

    /// Snapshot of `(id, peer)` for iteration (timer loop, inbound demux fallback).
    pub fn snapshot(&self) -> Vec<(PeerId, Arc<Peer>)> {
        self.peers.iter().map(|(k, v)| (*k, v.clone())).collect()
    }

    pub fn ids(&self) -> Vec<PeerId> {
        self.peers.keys().copied().collect()
    }
}
