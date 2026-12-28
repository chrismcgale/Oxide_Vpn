//! Untrusted bytes must never stop the parsers or the engine.
//!
//! This is a mutation test, not a coverage-guided fuzzer: it changes valid messages with a
//! deterministic generator, so a failure repeats. `OXIDE_FUZZ_ROUNDS` sets the number of rounds.
//! Each parser must return for all input, and an engine that received the same bytes must still
//! complete a real handshake.

use std::net::Ipv4Addr;
use std::time::Duration;

use oxide_common::keys::{generate_secret, public_from_secret};
use oxide_mimicry::quic;
use oxide_wg_core::testutil::{ipv4_packet, MockTun};
use oxide_wg_core::{Daita, Engine, PeerParams, Transport};
use tokio::net::UdpSocket;

const KEY: [u8; 32] = [0x5a; 32];

/// SplitMix64: small, and the same on each host.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn rounds() -> usize {
    std::env::var("OXIDE_FUZZ_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200)
}

/// One to four changes: a new byte, an extreme byte, a cut, more bytes, or a repeated part.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut m = seed.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(m.len());
        match rng.below(5) {
            0 if !m.is_empty() => m[at] = rng.next() as u8,
            // Lengths and counters fail at their limits.
            1 if !m.is_empty() => m[at] = [0x00, 0x01, 0x7f, 0x80, 0xff][rng.below(5)],
            2 => m.truncate(at),
            3 => {
                let len = rng.below(64);
                m.extend(rng.bytes(len));
            }
            _ => {
                let part = m[at..(at + rng.below(32)).min(m.len())].to_vec();
                m.extend(part);
            }
        }
    }
    m
}

/// The WireGuard message types, with the correct lengths and no valid MAC.
fn wireguard_messages(rng: &mut Rng) -> Vec<Vec<u8>> {
    [(1u8, 148), (2, 92), (3, 64), (4, 32), (4, 1452)]
        .into_iter()
        .map(|(kind, len)| {
            let mut m = rng.bytes(len);
            m[..4].copy_from_slice(&[kind, 0, 0, 0]);
            m
        })
        .collect()
}

/// Valid outer frames of each transport around `inner`.
fn frames(inner: &[u8], now: u64) -> Vec<Vec<u8>> {
    let cell_size = oxide_daita::DEFAULT_CELL_SIZE;
    let mut all = vec![
        inner.to_vec(),
        oxide_obfs::obfuscate(&KEY, inner),
        quic::initial_packet(inner, &KEY, now),
        quic::short_packet(inner),
        oxide_mimicry::frame_app_data(inner),
        oxide_daita::frame_cover(cell_size),
    ];
    if let Some(cell) = oxide_daita::frame_real(inner, cell_size) {
        all.push(oxide_obfs::obfuscate(&KEY, &cell));
        all.push(cell);
    }
    all
}

#[test]
fn parsers_accept_all_bytes_without_a_panic() {
    let mut rng = Rng(1);
    let now = 1_800_000_000;
    for _ in 0..rounds() {
        for inner in wireguard_messages(&mut rng) {
            for frame in frames(&inner, now) {
                let m = mutate(&mut rng, &frame);
                // A result can never be longer than its input.
                if let Some(p) = oxide_obfs::deobfuscate(&KEY, &m) {
                    assert!(p.len() < m.len());
                }
                if let Some((_, p)) = quic::verify_initial(&m, &KEY, now) {
                    assert!(p.len() < m.len());
                }
                if let Some(p) = quic::parse_short(&m) {
                    assert!(p.len() < m.len());
                }
                if let Some((used, _, p)) = oxide_mimicry::read_record(&m) {
                    assert!(used <= m.len() && p.len() < used);
                }
                if let Some(oxide_daita::Cell::Real(p)) = oxide_daita::parse(&m) {
                    assert!(p.len() < m.len());
                }
            }
        }
    }
}

/// Send the bytes to a server engine, and then connect a real client to it.
async fn engine_survives(wrap: fn(UdpSocket) -> Transport, daita: bool, seed: u64) {
    let server_key = generate_secret();
    let client_key = generate_secret();
    let bind = || async { UdpSocket::bind("127.0.0.1:0").await.unwrap() };
    let server_udp = bind().await;
    let server_addr = server_udp.local_addr().unwrap();
    let peer = |key, endpoint, ip: &str| PeerParams {
        public_key: key,
        preshared_key: None,
        endpoint,
        allowed_ips: vec![ip.parse().unwrap()],
        persistent_keepalive: None,
    };
    let engine = |key, params, udp, tun| {
        let e = Engine::build(key, vec![params], wrap(udp), tun);
        if daita {
            e.with_daita(Daita::framing(oxide_daita::DEFAULT_CELL_SIZE))
        } else {
            e
        }
    };

    let (server_tun, _inject, mut capture) = MockTun::pair();
    let server_peer = peer(public_from_secret(&client_key), None, "10.8.0.2/32");
    let server = tokio::spawn(engine(&server_key, server_peer, server_udp, server_tun).run());

    let mut rng = Rng(seed);
    // The QUIC transport compares the time in the token with the real clock.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let attacker = bind().await;
    for i in 0..rounds() {
        for inner in wireguard_messages(&mut rng) {
            for frame in frames(&inner, now) {
                let m = mutate(&mut rng, &frame);
                let _ = attacker.send_to(&m, server_addr).await;
            }
        }
        // Let the engine empty its socket buffer, so that it reads most of the datagrams.
        if i % 2 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    assert!(!server.is_finished(), "the engine stopped");

    let (client_tun, inject, _capture) = MockTun::pair();
    let client_peer = peer(
        public_from_secret(&server_key),
        Some(server_addr),
        "10.8.0.0/24",
    );
    let client = tokio::spawn(engine(&client_key, client_peer, bind().await, client_tun).run());
    let packet = ipv4_packet(
        Ipv4Addr::new(10, 8, 0, 2),
        Ipv4Addr::new(10, 8, 0, 1),
        b"after the bad datagrams",
    );
    inject.send(packet.clone()).unwrap();
    // The first real packet is also the first one that may come out of the tunnel.
    let received = tokio::time::timeout(Duration::from_secs(20), capture.recv())
        .await
        .expect("no handshake after the bad datagrams");
    assert_eq!(received, Some(packet));
    client.abort();
    server.abort();
}

#[tokio::test]
async fn the_engine_works_after_untrusted_datagrams() {
    engine_survives(Transport::plain, false, 2).await;
    engine_survives(|s| Transport::obfuscated(s, KEY), false, 3).await;
    engine_survives(|s| Transport::obfuscated(s, KEY), true, 4).await;
    engine_survives(|s| Transport::quic_mimic(s, KEY), false, 5).await;
}
