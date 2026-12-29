//! A bounded table of UDP flows: one upstream socket for each client address.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::BUF;

/// When the table is full, look for flows to remove at most once in this time. A flood of new
/// addresses must not cause a search for each datagram.
const EVICT_INTERVAL: Duration = Duration::from_millis(100);
/// A full table can remove a flow with no answer after this time.
const ANSWER_TIME: Duration = Duration::from_secs(1);

struct Flow {
    upstream: Arc<UdpSocket>,
    pump: tokio::task::AbortHandle,
    last_seen: Instant,
    /// The upstream sent a datagram to this client. A false source address gets no answer.
    answered: Arc<AtomicBool>,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

/// Forwards datagrams of many clients to one upstream address, and the replies back through the
/// listen socket.
///
/// Each flow uses a socket and a task, and the source address of a datagram can be false. So the
/// number of flows has a maximum. A full table removes the flows that got no answer from the
/// upstream, and keeps the flows that did.
pub struct Flows {
    listen: Arc<UdpSocket>,
    upstream: SocketAddr,
    max: usize,
    idle: Duration,
    table: Mutex<Table>,
}

struct Table {
    flows: HashMap<SocketAddr, Flow>,
    last_evict: Option<Instant>,
}

impl Flows {
    pub fn new(listen: Arc<UdpSocket>, upstream: SocketAddr, max: usize, idle: Duration) -> Self {
        Flows {
            listen,
            upstream,
            max,
            idle,
            table: Mutex::new(Table {
                flows: HashMap::new(),
                last_evict: None,
            }),
        }
    }

    pub async fn contains(&self, client: &SocketAddr) -> bool {
        self.table.lock().await.flows.contains_key(client)
    }

    #[cfg(test)]
    pub(crate) async fn len(&self) -> usize {
        self.table.lock().await.flows.len()
    }

    /// Remove the flows with no traffic from the client for the idle time.
    pub async fn reap(&self) {
        let mut table = self.table.lock().await;
        table.flows.retain(|_, f| f.last_seen.elapsed() < self.idle);
    }

    /// Send one datagram of `client` to the upstream. The first one opens a flow.
    pub async fn forward(&self, datagram: &[u8], client: SocketAddr) {
        let upstream = {
            let mut table = self.table.lock().await;
            match table.flows.get_mut(&client) {
                Some(flow) => {
                    flow.last_seen = Instant::now();
                    flow.upstream.clone()
                }
                None => {
                    if table.flows.len() >= self.max && !table.make_room(self.max) {
                        return;
                    }
                    match self.open(client).await {
                        Ok(flow) => {
                            let upstream = flow.upstream.clone();
                            table.flows.insert(client, flow);
                            upstream
                        }
                        Err(e) => {
                            debug!(%client, upstream = %self.upstream, error = %e, "cannot open a flow");
                            return;
                        }
                    }
                }
            }
        };
        if let Err(e) = upstream.send(datagram).await {
            warn!(%client, error = %e, "cannot forward a datagram");
        }
    }

    async fn open(&self, client: SocketAddr) -> io::Result<Flow> {
        // The clients and the upstream can use different address families.
        let any: IpAddr = match self.upstream {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let upstream = UdpSocket::bind((any, 0)).await?;
        upstream.connect(self.upstream).await?;
        let upstream = Arc::new(upstream);
        let answered = Arc::new(AtomicBool::new(false));

        let (listen, up, got_answer) = (self.listen.clone(), upstream.clone(), answered.clone());
        let pump = tokio::spawn(async move {
            let mut b = [0u8; BUF];
            // Reply through the listen socket, so the client sees the address that it sent to.
            while let Ok(n) = up.recv(&mut b).await {
                got_answer.store(true, Ordering::Relaxed);
                let _ = listen.send_to(&b[..n], client).await;
            }
        });
        debug!(%client, upstream = %self.upstream, "new flow");
        Ok(Flow {
            upstream,
            pump: pump.abort_handle(),
            last_seen: Instant::now(),
            answered,
        })
    }
}

impl Table {
    fn make_room(&mut self, max: usize) -> bool {
        if self
            .last_evict
            .is_some_and(|t| t.elapsed() < EVICT_INTERVAL)
        {
            return false;
        }
        self.last_evict = Some(Instant::now());
        self.flows.retain(|_, f| {
            f.answered.load(Ordering::Relaxed) || f.last_seen.elapsed() < ANSWER_TIME
        });
        let room = self.flows.len() < max;
        warn!(max, room, "the flow table was full");
        room
    }
}
