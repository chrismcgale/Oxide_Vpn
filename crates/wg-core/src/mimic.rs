//! TLS-mimicry transport: carry the tunnel in TLS-format records over TCP.
//!
//! Presents the same datagram `send_to`/`recv_from` interface the engine expects, but
//! over TCP with a mimicked TLS 1.3 handshake ([`oxide_mimicry`]) and each datagram
//! wrapped as a TLS `application_data` record. Payloads are obfuscated ([`oxide_obfs`])
//! first, so the record contents are high-entropy like real TLS. To a censor the flow is
//! a TCP:443 connection with a TLS ClientHello (SNI included), a ServerHello, and a
//! stream of application_data — i.e. someone browsing a website.
//!
//! Client side: one TCP stream to the server. Server side: an accept loop that
//! demultiplexes many client connections back into the engine's per-peer model, keyed by
//! the client's TCP source address.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{timeout_at, Instant};
use tracing::debug;

use oxide_mimicry::{
    client_hello, frame_app_data, read_record, server_hello, REC_APPLICATION_DATA,
};
use oxide_obfs::{deobfuscate, obfuscate};

/// The hostname we pretend to be visiting. A high-reputation domain a censor is unlikely
/// to block wholesale.
const SNI: &str = "www.cloudflare.com";

const READ_CHUNK: usize = 4096;

pub struct MimicTransport {
    inner: Inner,
}

enum Inner {
    Client(ClientSide),
    Server(ServerSide),
}

struct ClientSide {
    write: Mutex<OwnedWriteHalf>,
    reader: Mutex<Reader>,
    key: [u8; 32],
    peer: SocketAddr,
}

struct Reader {
    half: OwnedReadHalf,
    acc: Vec<u8>,
}

/// Bounds for the server. Any host can open a TCP connection, and each one uses a file descriptor
/// and memory.
#[derive(Clone, Copy)]
struct Limits {
    connections: usize,
    /// For one client address. Some clients share an address behind NAT.
    per_address: usize,
    /// A new connection must send its first valid tunnel datagram in this time.
    first_datagram: Duration,
}

const LIMITS: Limits = Limits {
    connections: 4096,
    per_address: 64,
    first_datagram: Duration::from_secs(10),
};
/// Datagrams that wait for one client, or for the engine. As with UDP, a full queue to a client
/// drops datagrams.
const QUEUE: usize = 1024;
/// The delay after a failed `accept`, for example with no free file descriptor.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

type OutMap = Arc<StdMutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

struct ServerSide {
    inbound: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    outbound: OutMap,
    local_addr: SocketAddr,
    key: [u8; 32],
}

impl MimicTransport {
    /// Connect to `server` and send the mimicked ClientHello.
    pub async fn connect(server: SocketAddr, key: [u8; 32]) -> io::Result<Self> {
        let stream = TcpStream::connect(server).await?;
        let _ = stream.set_nodelay(true);
        let (read, mut write) = stream.into_split();
        write.write_all(&client_hello(SNI)).await?;
        Ok(MimicTransport {
            inner: Inner::Client(ClientSide {
                write: Mutex::new(write),
                reader: Mutex::new(Reader {
                    half: read,
                    acc: Vec::new(),
                }),
                key,
                peer: server,
            }),
        })
    }

    /// Listen on `addr`, accepting mimicked TLS connections from clients.
    pub async fn bind(addr: SocketAddr, key: [u8; 32]) -> io::Result<Self> {
        Self::bind_with(addr, key, LIMITS)
    }

    fn bind_with(addr: SocketAddr, key: [u8; 32], limits: Limits) -> io::Result<Self> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        socket.set_reuseaddr(true)?;
        // The accepted connections inherit this. It removes the clients that disappeared.
        socket.set_keepalive(true)?;
        socket.bind(addr)?;
        let listener = socket.listen(1024)?;
        let local_addr = listener.local_addr()?;
        let (in_tx, in_rx) = mpsc::channel(QUEUE);
        let outbound: OutMap = OutMap::default();
        tokio::spawn(accept_loop(listener, key, limits, in_tx, outbound.clone()));

        Ok(MimicTransport {
            inner: Inner::Server(ServerSide {
                inbound: Mutex::new(in_rx),
                outbound,
                local_addr,
                key,
            }),
        })
    }

    /// The bound address (server side only).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.inner {
            Inner::Server(s) => Some(s.local_addr),
            Inner::Client(_) => None,
        }
    }

    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match &self.inner {
            Inner::Client(c) => {
                let framed = frame_app_data(&obfuscate(&c.key, buf));
                c.write.lock().await.write_all(&framed).await?;
                Ok(buf.len())
            }
            Inner::Server(s) => {
                let framed = frame_app_data(&obfuscate(&s.key, buf));
                if let Some(tx) = s.outbound.lock().unwrap().get(&addr) {
                    let _ = tx.try_send(framed);
                }
                Ok(buf.len())
            }
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match &self.inner {
            Inner::Client(c) => {
                let mut r = c.reader.lock().await;
                loop {
                    if let Some((consumed, ct, payload)) = read_record(&r.acc) {
                        r.acc.drain(..consumed);
                        // Only application_data carries our datagrams; skip the server's
                        // handshake / change_cipher_spec / fake-cert records.
                        if ct == REC_APPLICATION_DATA {
                            if let Some(data) = deobfuscate(&c.key, &payload) {
                                let n = data.len().min(buf.len());
                                buf[..n].copy_from_slice(&data[..n]);
                                return Ok((n, c.peer));
                            }
                        }
                        continue;
                    }
                    let mut tmp = [0u8; READ_CHUNK];
                    let n = r.half.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "mimic stream closed",
                        ));
                    }
                    r.acc.extend_from_slice(&tmp[..n]);
                }
            }
            Inner::Server(s) => match s.inbound.lock().await.recv().await {
                Some((data, addr)) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok((n, addr))
                }
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mimic inbound closed",
                )),
            },
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    key: [u8; 32],
    limits: Limits,
    in_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    outbound: OutMap,
) {
    while !in_tx.is_closed() {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                debug!(error = %e, "mimic: accept failed");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let (out_tx, out_rx) = mpsc::channel(QUEUE);
        {
            let mut map = outbound.lock().unwrap();
            let same_address = map.keys().filter(|p| p.ip() == peer.ip()).count();
            if map.len() >= limits.connections || same_address >= limits.per_address {
                debug!(%peer, "mimic: too many connections");
                continue;
            }
            map.insert(peer, out_tx);
        }
        let _ = stream.set_nodelay(true);
        debug!(%peer, "mimic: accepted TLS-looking connection");
        let (in_tx, outbound) = (in_tx.clone(), outbound.clone());
        tokio::spawn(async move {
            let (read, write) = stream.into_split();
            // The end of one half ends the other half.
            tokio::select! {
                () = writer(write, out_rx) => {}
                () = reader(read, peer, key, in_tx, limits.first_datagram) => {}
            }
            outbound.lock().unwrap().remove(&peer);
        });
    }
}

/// Send a mimicked ServerHello, and then the framed datagrams from the queue.
async fn writer(mut write: OwnedWriteHalf, mut rx: mpsc::Receiver<Vec<u8>>) {
    let mut next = Some(server_hello());
    while let Some(bytes) = next {
        if write.write_all(&bytes).await.is_err() {
            return;
        }
        next = rx.recv().await;
    }
}

/// Read TLS records from one client, decode application_data into datagrams, and forward
/// them (tagged with the client's address) to the shared inbound channel. A full channel stops
/// the read, so TCP slows the client down.
async fn reader(
    mut read: OwnedReadHalf,
    peer: SocketAddr,
    key: [u8; 32],
    in_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    first_datagram: Duration,
) {
    let mut acc: Vec<u8> = Vec::new();
    let mut tmp = [0u8; READ_CHUNK];
    let mut deadline = Some(Instant::now() + first_datagram);
    loop {
        while let Some((consumed, ct, payload)) = read_record(&acc) {
            acc.drain(..consumed);
            if ct == REC_APPLICATION_DATA {
                if let Some(data) = deobfuscate(&key, &payload) {
                    deadline = None;
                    if in_tx.send((data, peer)).await.is_err() {
                        return;
                    }
                }
            }
            // else: skip the client's ClientHello / other handshake records.
        }
        let more = async {
            match deadline {
                Some(at) => timeout_at(at, read.read(&mut tmp)).await.unwrap_or(Ok(0)),
                None => read.read(&mut tmp).await,
            }
        };
        match more.await {
            Ok(0) | Err(_) => return,
            Ok(n) => acc.extend_from_slice(&tmp[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passive observer of the client's first bytes must see a TLS ClientHello.
    #[tokio::test]
    async fn client_first_bytes_look_like_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sniff = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = stream.read(&mut buf).await.unwrap();
            buf[..n].to_vec()
        });

        let _client = MimicTransport::connect(addr, [1u8; 32]).await.unwrap();
        let first = sniff.await.unwrap();

        // TLS handshake record + ClientHello + the SNI on the wire.
        assert_eq!(first[0], 0x16);
        assert_eq!(&first[1..3], &[0x03, 0x01]);
        assert_eq!(first[5], 0x01);
        assert!(first.windows(SNI.len()).any(|w| w == SNI.as_bytes()));
    }

    /// Wait until the server closes the connection. False if it stays open.
    async fn closes(stream: &mut TcpStream) -> bool {
        let mut buf = [0u8; 4096];
        let end = async { while !matches!(stream.read(&mut buf).await, Ok(0) | Err(_)) {} };
        tokio::time::timeout(Duration::from_millis(600), end)
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn the_server_limits_its_connections() {
        let key = [1u8; 32];
        let limits = Limits {
            connections: 10,
            per_address: 2,
            first_datagram: Duration::from_millis(200),
        };
        let server = MimicTransport::bind_with("127.0.0.1:0".parse().unwrap(), key, limits);
        let server = server.unwrap();
        let addr = server.local_addr().unwrap();

        let client = MimicTransport::connect(addr, key).await.unwrap();
        client.send_to(b"hello", addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, client_addr) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");

        // The second connection sends nothing valid. The third one is over the limit.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        silent.write_all(&client_hello(SNI)).await.unwrap();
        let start = Instant::now();
        let mut refused = TcpStream::connect(addr).await.unwrap();
        assert!(closes(&mut refused).await, "no limit for one address");
        assert!(start.elapsed() < limits.first_datagram);
        assert!(closes(&mut silent).await, "a silent connection stays open");

        // The client with a tunnel stays, and a closed connection makes room.
        let next = MimicTransport::connect(addr, key).await.unwrap();
        next.send_to(b"next", addr).await.unwrap();
        let (n, _) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"next");
        server.send_to(b"reply", client_addr).await.unwrap();
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply");
    }
}
