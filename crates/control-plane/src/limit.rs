//! Request limits by client address.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use ipnet::IpNet;

/// Entries that a limiter can hold. At this number it starts again with an empty table: a person
/// with this many addresses has no useful limit, and the memory must stay small.
const MAX_ENTRIES: usize = 100_000;

struct Window {
    start: Instant,
    count: u32,
}

/// A maximum number of requests for each client in a fixed window.
pub struct Limiter {
    max: u32,
    window: Duration,
    state: Mutex<State>,
}

struct State {
    entries: HashMap<IpAddr, Window>,
    last_sweep: Instant,
}

impl Limiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Limiter {
            max,
            window,
            state: Mutex::new(State {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    /// Whether the client is at the limit now. Does not count a request.
    fn is_full(&self, ip: IpAddr, now: Instant) -> bool {
        let state = self.state.lock().unwrap();
        state
            .entries
            .get(&client_key(ip))
            .is_some_and(|w| w.count >= self.max && now.duration_since(w.start) <= self.window)
    }

    /// Count a request from `ip` at `now`. False if the client is over the limit.
    pub fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap();
        let expired = |w: &Window| now.duration_since(w.start) > self.window;
        if now.duration_since(state.last_sweep) > self.window {
            state.entries.retain(|_, w| !expired(w));
            state.last_sweep = now;
        }
        if state.entries.len() >= MAX_ENTRIES {
            state.entries.clear();
        }
        let w = state.entries.entry(client_key(ip)).or_insert(Window {
            start: now,
            count: 0,
        });
        if expired(w) {
            *w = Window {
                start: now,
                count: 0,
            };
        }
        if w.count >= self.max {
            return false;
        }
        w.count += 1;
        true
    }
}

/// The limit for the API of the VPN servers. A server with a correct token has no limit, also if
/// a different client behind the same proxy fails.
pub struct ServerAuth {
    failures: Limiter,
    /// Tokens that were correct. Only a real server can add one, so the set stays small.
    correct: Mutex<HashSet<String>>,
}

impl ServerAuth {
    pub fn new(max_failures: u32, window: Duration) -> Self {
        ServerAuth {
            failures: Limiter::new(max_failures, window),
            correct: Mutex::default(),
        }
    }

    /// Whether to look at a request at all. A refused one does not cost a database request.
    pub fn allow(&self, client: IpAddr, token: Option<&str>, now: Instant) -> bool {
        let known = token.is_some_and(|t| self.correct.lock().unwrap().contains(t));
        known || !self.failures.is_full(client, now)
    }

    /// Record the answer to a request that [`Self::allow`] let through.
    pub fn record(&self, client: IpAddr, token: Option<String>, status: StatusCode, now: Instant) {
        // Success needs a correct token. A bad request can get its error before the token check.
        if status.is_success() {
            self.correct.lock().unwrap().extend(token);
        } else if status.is_client_error() {
            if status == StatusCode::UNAUTHORIZED {
                if let Some(token) = token {
                    self.correct.lock().unwrap().remove(&token);
                }
            }
            self.failures.allow(client, now);
        }
    }
}

/// One client usually has a full IPv6 `/64`, so the limit is for the `/64`.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

/// The address of the client. `X-Forwarded-For` counts only if a trusted proxy sent the request.
/// The client controls the left part of that header, so the search starts at the right and stops
/// at the first address that is not a trusted proxy.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(&ip));
    let mut client = peer.to_canonical();
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| v.to_str().unwrap_or_default().split(','))
        .collect();
    for hop in forwarded.into_iter().rev() {
        if !is_trusted(client) {
            break;
        }
        let hop = hop.trim();
        let parsed = hop
            .parse::<IpAddr>()
            .or_else(|_| hop.parse::<SocketAddr>().map(|a| a.ip()));
        let Ok(ip) = parsed else { break };
        client = ip.to_canonical();
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn forwarded(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn the_header_counts_only_from_a_trusted_proxy() {
        let proxy = [
            "127.0.0.0/8".parse().unwrap(),
            "10.0.0.2/32".parse().unwrap(),
        ];
        let h = forwarded(&["203.0.113.9"]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &proxy), ip("203.0.113.9"));
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &[]), ip("127.0.0.1"));
        assert_eq!(
            client_ip(ip("198.51.100.7"), &h, &proxy),
            ip("198.51.100.7")
        );

        // The client wrote 1.1.1.1. Two trusted proxies added the other addresses.
        let h = forwarded(&["1.1.1.1, 203.0.113.9", "10.0.0.2"]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &proxy), ip("203.0.113.9"));

        let h = forwarded(&["203.0.113.9, junk"]);
        assert_eq!(client_ip(ip("127.0.0.1"), &h, &proxy), ip("127.0.0.1"));
        let h = forwarded(&["[2001:db8::1]:4711"]);
        assert_eq!(
            client_ip(ip("::ffff:127.0.0.1"), &h, &proxy),
            ip("2001:db8::1")
        );
    }

    #[test]
    fn an_ipv6_client_has_one_limit_for_its_64() {
        let limiter = Limiter::new(1, Duration::from_secs(60));
        let now = Instant::now();
        assert!(limiter.allow(ip("2001:db8:0:1::1"), now));
        assert!(!limiter.allow(ip("2001:db8:0:1:ffff::2"), now));
        assert!(limiter.allow(ip("2001:db8:0:2::1"), now));
    }

    #[test]
    fn old_entries_go_away() {
        let limiter = Limiter::new(1, Duration::from_secs(60));
        let start = Instant::now();
        for i in 0..1000u32 {
            assert!(limiter.allow(IpAddr::V4(i.into()), start));
        }
        assert!(!limiter.allow(ip("0.0.0.1"), start));
        let later = start + Duration::from_secs(61);
        assert!(limiter.allow(ip("0.0.0.1"), later));
        assert_eq!(limiter.state.lock().unwrap().entries.len(), 1);
    }
}
