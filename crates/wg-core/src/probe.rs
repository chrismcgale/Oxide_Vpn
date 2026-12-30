//! A probe that a server answers without a session. A client uses it for two measurements that
//! need no registration and no privilege:
//!
//!   * the delay to a server, on the UDP port itself, so a firewall that drops TCP does not
//!     matter;
//!   * the largest datagram that the path to a server carries, for the tunnel MTU.
//!
//! The probe is a WireGuard handshake initiation from a key that all clients know, followed by
//! zeros up to the size that is measured. The server answers with a cookie reply of the same size.
//!
//! What it shows to others: only a person with the public key of the server can make a probe that
//! gets an answer (the first MAC of WireGuard), and the answer is never larger than the probe. A
//! probe makes no state and moves no endpoint. A server without this code, and kernel WireGuard,
//! drop it because of its length.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as XPublicKey, StaticSecret};

use oxide_common::PublicKey;

/// Length of a WireGuard handshake initiation.
pub(crate) const INITIATION_LEN: usize = 148;
/// Length of a WireGuard cookie reply.
const REPLY_LEN: usize = 64;
/// The smallest probe. A longer datagram than an initiation is never a handshake.
pub const MIN_PROBE_LEN: usize = INITIATION_LEN + 1;

/// The private key that marks a probe. It is public on purpose: it identifies nobody.
const PROBE_KEY: [u8; 32] = *b"oxide-vpn path probe, not secret";

pub(crate) fn probe_public() -> XPublicKey {
    XPublicKey::from(&StaticSecret::from(PROBE_KEY))
}

/// A probe for the server with `server_key`, `len` bytes long (at least [`MIN_PROBE_LEN`]).
/// `id` comes back in the answer.
pub fn probe(server_key: &PublicKey, id: u32, len: usize) -> Vec<u8> {
    let mut tunn = Tunn::new(
        StaticSecret::from(PROBE_KEY),
        XPublicKey::from(server_key.0),
        None,
        None,
        // boringtun puts its session counter in the low 8 bits.
        id & 0x00ff_ffff,
        None,
    );
    let mut buf = [0u8; INITIATION_LEN];
    let mut out = match tunn.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        // Only a buffer that is too small or a handshake in progress, and neither is possible.
        _ => unreachable!("a new Tunn always makes an initiation"),
    };
    out.resize(len.max(MIN_PROBE_LEN), 0);
    out
}

/// The `id` of the probe that `datagram` answers, if it is an answer.
pub fn answered(datagram: &[u8]) -> Option<u32> {
    if datagram.len() < REPLY_LEN || datagram[..4] != [3, 0, 0, 0] {
        return None;
    }
    let receiver = u32::from_le_bytes(datagram[4..8].try_into().ok()?);
    Some(receiver >> 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_has_the_asked_length_and_an_answer_gives_the_id() {
        let key = oxide_common::keys::public_from_secret(&oxide_common::keys::generate_secret());
        assert_eq!(probe(&key, 7, 0).len(), MIN_PROBE_LEN);
        assert_eq!(probe(&key, 7, 1412).len(), 1412);
        let mut reply = vec![0u8; 300];
        reply[0] = 3;
        reply[4..8].copy_from_slice(&(7u32 << 8).to_le_bytes());
        assert_eq!(answered(&reply), Some(7));
        assert_eq!(answered(&probe(&key, 7, 200)), None);
        assert_eq!(answered(&reply[..63]), None);
    }
}
