//! Kill switch: block all outbound traffic that doesn't go through the tunnel.
//!
//! If the tunnel drops, the OS falls back to the default route and sends plaintext to the ISP.
//! The kill switch prevents that with an nftables `output` chain whose policy is `drop`. It
//! permits only:
//!   * loopback,
//!   * traffic out the tunnel interface,
//!   * the endpoints that the caller gives: the VPN server (UDP, or TCP for the `mimic`
//!     transport) and the control plane (TCP),
//!   * IPv6 neighbour discovery, but only if one of those endpoints is IPv6. Without it the
//!     host cannot find the link address of its IPv6 gateway.
//!
//! A `forward` chain, also with a `drop` policy, does the same for traffic that the host routes for
//! others: containers, virtual machines, a hotspot. It permits only the tunnel interface, in the
//! two directions. So with the kill switch, networks behind the host cannot reach each other.
//!
//! The chains are in the `inet` family, so the policy applies to IPv4 and IPv6.
//!
//! [`enable`] replaces the rules in one transaction, so a change of server has no moment without
//! a drop policy. This module does not decide when to remove the table. The table stays until
//! [`disable`], also if the process stops, so a crash blocks traffic and does not leak it.
//!
//! Limits: the chains filter IP packets that the host sends or routes. A guest on a layer 2 bridge
//! with a physical interface does not go through them. The chains filter IP packets only. ARP and raw packet sockets (DHCP clients use these)
//! are not affected. Every local process can send to a permitted endpoint.
//!
//! The rules go over **netlink** (via `rustables`), with no `nft` binary. The permit set is pure
//! data ([`permits`]) so tests can check the policy without the kernel. (Server NAT still uses
//! `nft`, see [`crate::nat`], because rustables cannot express its MSS-clamp rule.)

use std::io;

use oxide_common::killswitch::{PermittedEndpoint, L4};
use rustables::error::QueryError;
use rustables::expr::{
    Bitwise, Cmp, CmpOp, ConnTrackState, Conntrack, ConntrackKey, Meta, MetaType, Payload, Register,
};
use rustables::sys::NFT_PAYLOAD_TRANSPORT_HEADER;
use rustables::{
    Batch, Chain, ChainPolicy, ChainType, Hook, HookClass, MsgType, Protocol, ProtocolFamily, Rule,
    Table,
};

const TABLE: &str = "oxide-ks";

/// A single permit in a kill-switch chain. Everything not matched by a permit is
/// dropped by the chain's `drop` policy. Pure data so the policy is testable without the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permit {
    /// Allow traffic leaving via this interface (by name): loopback and the tunnel.
    OutInterface(String),
    /// Allow traffic that comes in on this interface if it belongs to a flow that is not new:
    /// replies from the tunnel to a forwarded flow. The VPN server cannot start a connection.
    RepliesFrom(String),
    /// Allow traffic to one remote address, protocol and port.
    Endpoint(PermittedEndpoint),
    /// Allow one ICMPv6 message type (neighbour solicitation or advertisement).
    Icmpv6Type(u8),
}

/// ICMPv6 neighbour solicitation and neighbour advertisement (RFC 4861).
const NEIGHBOUR_DISCOVERY: [u8; 2] = [135, 136];

/// The permit set for a tunnel on `tun_if` and the given remote endpoints. The order is
/// irrelevant (all are `accept`); the chain's `drop` policy blocks the rest.
pub fn permits(tun_if: &str, endpoints: &[PermittedEndpoint]) -> Vec<Permit> {
    let mut permits = vec![
        Permit::OutInterface("lo".to_string()),
        Permit::OutInterface(tun_if.to_string()),
    ];
    permits.extend(endpoints.iter().copied().map(Permit::Endpoint));
    if endpoints.iter().any(|e| e.addr.is_ipv6()) {
        permits.extend(NEIGHBOUR_DISCOVERY.map(Permit::Icmpv6Type));
    }
    permits
}

/// The permit set for traffic that the host forwards: only through the tunnel.
pub fn forward_permits(tun_if: &str) -> Vec<Permit> {
    vec![
        Permit::OutInterface(tun_if.to_string()),
        Permit::RepliesFrom(tun_if.to_string()),
    ]
}

/// Install the kill switch, or replace the rules of an active one with no gap between them.
pub fn enable(tun_if: &str, endpoints: &[PermittedEndpoint]) -> io::Result<()> {
    apply(&permits(tun_if, endpoints), &forward_permits(tun_if))
        .map_err(|e| io::Error::other(format!("installing kill switch via netlink: {e}")))
}

/// Build the `inet oxide-ks` table + `drop`-policy chains + one accept rule per permit, and send
/// it as one netlink transaction. The first add makes the delete valid when there is no
/// table; the delete then removes the old rules in the same transaction.
fn apply(output: &[Permit], forward: &[Permit]) -> Result<(), Box<dyn std::error::Error>> {
    let mut batch = Batch::new();

    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    batch.add(&table, MsgType::Add);
    batch.add(&table, MsgType::Del);
    batch.add(&table, MsgType::Add);

    add_chain(&mut batch, &table, "output", HookClass::Out, output)?;
    add_chain(&mut batch, &table, "forward", HookClass::Forward, forward)?;
    batch.send()?;
    Ok(())
}

/// Add a chain that drops all packets except the permitted ones.
fn add_chain(
    batch: &mut Batch,
    table: &Table,
    name: &str,
    hook: HookClass,
    permits: &[Permit],
) -> Result<(), Box<dyn std::error::Error>> {
    let chain = Chain::new(table)
        .with_name(name)
        .with_hook(Hook::new(hook, 0))
        .with_type(ChainType::Filter)
        .with_policy(ChainPolicy::Drop);
    batch.add(&chain, MsgType::Add);

    for p in permits {
        let rule = match p {
            Permit::OutInterface(name) => Rule::new(&chain)?.oiface(name)?.accept(),
            Permit::RepliesFrom(name) => {
                let states = ConnTrackState::ESTABLISHED | ConnTrackState::RELATED;
                // The register has the state as a number in host byte order.
                let mask = Bitwise::new(states.bits().to_ne_bytes(), 0u32.to_ne_bytes())?;
                Rule::new(&chain)?
                    .iiface(name)?
                    .with_expr(Conntrack::new(ConntrackKey::State))
                    .with_expr(mask)
                    .with_expr(Cmp::new(CmpOp::Neq, 0u32.to_ne_bytes()))
                    .accept()
            }
            Permit::Endpoint(PermittedEndpoint { addr, proto }) => {
                let proto = match proto {
                    L4::Tcp => Protocol::TCP,
                    L4::Udp => Protocol::UDP,
                };
                Rule::new(&chain)?
                    .daddr(addr.ip())
                    .dport(addr.port(), proto)
                    .accept()
            }
            Permit::Icmpv6Type(ty) => Rule::new(&chain)?
                .with_expr(Meta::new(MetaType::L4Proto))
                .with_expr(Cmp::new(CmpOp::Eq, [libc::IPPROTO_ICMPV6 as u8]))
                .with_expr(
                    Payload::default()
                        .with_base(NFT_PAYLOAD_TRANSPORT_HEADER)
                        .with_offset(0u32)
                        .with_len(1u32)
                        .with_dreg(Register::Reg1),
                )
                .with_expr(Cmp::new(CmpOp::Eq, [*ty]))
                .accept(),
        };
        batch.add(&rule, MsgType::Add);
    }
    Ok(())
}

/// Remove the kill switch. A table that does not exist is not an error. All other failures are,
/// for example no privilege: the caller must not report that traffic is free when it is not.
pub fn disable() -> io::Result<()> {
    let mut batch = Batch::new();
    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    batch.add(&table, MsgType::Del);
    match batch.send() {
        Ok(()) => Ok(()),
        Err(QueryError::NetlinkError(e)) => match io::Error::from_raw_os_error(e.error.abs()) {
            e if e.kind() == io::ErrorKind::NotFound => Ok(()),
            e => Err(e),
        },
        Err(e) => Err(io::Error::other(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `unblock` said that the traffic was free when a normal user could not remove the rules.
    #[test]
    fn a_removal_without_privilege_is_an_error() {
        // Capabilities belong to a thread, so this is correct also when root runs the tests.
        let result = std::thread::spawn(|| {
            let header = [0x2008_0522u32, 0]; // version 3, this thread
            let none = [0u32; 6];
            // SAFETY: the two arrays have the size that version 3 of the call reads.
            let rc = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), none.as_ptr()) };
            assert_eq!(rc, 0, "{}", io::Error::last_os_error());
            disable()
        });
        let error = result.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    }

    #[test]
    fn permits_only_lo_the_tunnel_and_the_given_endpoints() {
        let server = PermittedEndpoint::udp("203.0.113.7:51820".parse().unwrap());
        let control_plane = PermittedEndpoint::tcp("198.51.100.1:443".parse().unwrap());
        assert_eq!(
            permits("oxide0", &[server, control_plane]),
            vec![
                Permit::OutInterface("lo".into()),
                Permit::OutInterface("oxide0".into()),
                Permit::Endpoint(server),
                Permit::Endpoint(control_plane),
            ]
        );
    }

    #[test]
    fn neighbour_discovery_is_permitted_only_for_an_ipv6_endpoint() {
        let v4 = PermittedEndpoint::udp("203.0.113.7:51820".parse().unwrap());
        let v6 = PermittedEndpoint::udp("[2001:db8::1]:51820".parse().unwrap());
        let has_nd = |endpoints: &[PermittedEndpoint]| {
            permits("oxide0", endpoints)
                .iter()
                .any(|p| matches!(p, Permit::Icmpv6Type(_)))
        };
        assert!(!has_nd(&[]));
        assert!(!has_nd(&[v4]));
        assert!(has_nd(&[v4, v6]));
    }
}
