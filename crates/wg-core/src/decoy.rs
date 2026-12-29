//! Decoy-forwarding: answer an unauthenticated QUIC probe with a response from a real server.
//!
//! The authenticated Initial (see `oxide_mimicry::quic`) makes forged, stale and replayed Initials
//! get no response. But silence is also a signal: a real QUIC server answers a well-formed Initial.
//!
//! With a decoy backend, the server forwards an unauthenticated first datagram to that backend and
//! relays both directions. The prober gets a genuine response, from our own port. The source stays
//! with the backend for the life of the flow.
//!
//! Mechanically this is the [`oxide_relay`] pattern, triggered by an auth failure rather
//! than a routing table: one private upstream UDP socket per prober source, and the backend
//! replies go back to the prober **through the main listen socket**, so the answer appears to
//! come from the server's own port. The number of probers has a maximum ([`Flows`]).
//!
//! Limits:
//!   * Only the `quic` transport has it, and it is off until `decoy_backend` is set.
//!   * It works best when `backend` is a real service on the same host.
//!   * It does not hide the authenticated flows. Our Initial is not valid QUIC, so an observer can
//!     find them, and can compare their behaviour with the flows that go to the backend.
//!   * A prober with an account has the obfuscation key and can make a valid Initial.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

use oxide_relay::Flows;

/// Drop a prober's decoy flow after this much inactivity (bounds state under a probe flood).
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum number of probers at one time. Each one uses a file descriptor.
const MAX_FLOWS: usize = 256;
/// How often to sweep idle flows.
const REAP_INTERVAL: Duration = Duration::from_secs(30);

/// Proxies unauthenticated first-contact traffic to a real backend so the server answers
/// like an ordinary QUIC/HTTP-3 endpoint. Held behind an `Arc` by the transport.
pub struct DecoyForwarder {
    flows: Flows,
}

impl DecoyForwarder {
    /// Create a forwarder over the given listen socket and backend, and start the idle-flow
    /// reaper. `listen` must be the same socket the transport receives on: the responses go back
    /// out through it.
    pub fn new(listen: Arc<UdpSocket>, backend: SocketAddr) -> Arc<Self> {
        let decoy = Arc::new(DecoyForwarder {
            flows: Flows::new(listen, backend, MAX_FLOWS, IDLE_TIMEOUT),
        });
        let weak = Arc::downgrade(&decoy);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(REAP_INTERVAL);
            loop {
                tick.tick().await;
                let Some(decoy) = weak.upgrade() else { return };
                decoy.flows.reap().await;
            }
        });
        decoy
    }

    /// Whether `src` has already been classified as a prober (has a live decoy flow), so the
    /// transport keeps forwarding it instead of trying to authenticate it again.
    pub async fn is_decoy(&self, src: &SocketAddr) -> bool {
        self.flows.contains(src).await
    }

    /// Forward one datagram from a prober `src` to the decoy backend.
    pub async fn forward(&self, datagram: &[u8], src: SocketAddr) {
        self.flows.forward(datagram, src).await;
    }
}
