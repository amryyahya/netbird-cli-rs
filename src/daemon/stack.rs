//! The in-process TCP/IP stack. Android gives apps no TUN device, so overlay connections
//! start and end here.
//!
//! It trusts the packets it is given: `inbound` decides which ones get here.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, CongestionControl, State};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket};
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

pub const DEFAULT_MTU: usize = 1280;
const RECEIVE_BUFFER: usize = 256 * 1024;
const SEND_BUFFER: usize = 128 * 1024;
const KEEP_ALIVE: SmolDuration = SmolDuration::from_secs(45);
/// smoltcp also applies this to idle connections, so it has to exceed the keep-alive.
const DEAD_AFTER: SmolDuration = SmolDuration::from_secs(150);
const LINGER: Duration = Duration::from_secs(20);
/// When smoltcp cannot remember another gap in the received data, it drops the packet
/// without answering, and a download over a lossy relay can stall. So there has to be
/// room for the worst case, every other packet missing. Set in `.cargo/config.toml`.
const _: () =
    assert!(smoltcp::config::ASSEMBLER_MAX_SEGMENT_COUNT > RECEIVE_BUFFER / (DEFAULT_MTU - 40) / 2);
/// Connections from here start at these ports. The ones below belong to the servers on this
/// device, so the two kinds of packets cannot be confused.
pub const FIRST_LOCAL_PORT: u16 = 61000;
const MAX_QUEUED_PACKETS: usize = 1024;

#[derive(Clone)]
pub struct Stack {
    inner: Arc<Mutex<Inner>>,
    wake: Arc<Notify>,
}

struct Inner {
    interface: Interface,
    device: Queues,
    sockets: SocketSet<'static>,
    closing: Vec<(SocketHandle, Instant)>,
    started: Instant,
    next_port: u16,
}

struct Queues {
    received: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Stack {
    pub fn new(mtu: usize) -> Self {
        let mut device = Queues {
            received: VecDeque::new(),
            outgoing: VecDeque::new(),
            mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut interface = Interface::new(config, &mut device, SmolInstant::ZERO);
        // The gateway is never contacted, but without a route smoltcp sends nothing out.
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1))
            .expect("the route table is empty");
        Self {
            inner: Arc::new(Mutex::new(Inner {
                interface,
                device,
                sockets: SocketSet::new(Vec::new()),
                closing: Vec::new(),
                started: Instant::now(),
                next_port: rand::Rng::gen_range(
                    &mut rand::thread_rng(),
                    FIRST_LOCAL_PORT..u16::MAX,
                ),
            })),
            wake: Arc::new(Notify::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("stack lock")
    }

    pub fn set_address(&self, address: Ipv4Addr) {
        self.lock().interface.update_ip_addrs(|list| {
            list.clear();
            let _ = list.push(IpCidr::new(address.into(), 32));
        });
    }

    /// Takes a decrypted TCP packet from a peer.
    pub fn receive(&self, packet: &[u8]) {
        let mut inner = self.lock();
        if inner.is_repeated_opening(packet) {
            return;
        }
        if inner.device.received.len() < MAX_QUEUED_PACKETS {
            inner.device.received.push_back(packet.to_vec());
            self.wake.notify_one();
        }
    }

    /// Queues a finished packet of another protocol.
    pub fn send(&self, packet: Vec<u8>) {
        let mut inner = self.lock();
        if inner.device.outgoing.len() < MAX_QUEUED_PACKETS {
            inner.device.outgoing.push_back(packet);
            self.wake.notify_one();
        }
    }

    /// Advances all connections. Returns the packets to send, and when to call again.
    pub fn poll(&self) -> (VecDeque<Vec<u8>>, Option<Duration>) {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let now = SmolInstant::from_micros(inner.started.elapsed().as_micros() as i64);
        inner
            .interface
            .poll(now, &mut inner.device, &mut inner.sockets);
        let sockets = &mut inner.sockets;
        inner.closing.retain(|&(handle, deadline)| {
            let state = sockets.get::<tcp::Socket>(handle).state();
            let done = matches!(state, State::Closed | State::TimeWait);
            if done || Instant::now() > deadline {
                sockets.remove(handle);
                return false;
            }
            true
        });
        let mut delay = inner
            .interface
            .poll_delay(now, &inner.sockets)
            .map(|d| Duration::from_micros(d.total_micros()));
        if !inner.closing.is_empty() {
            delay = Some(delay.map_or(LINGER, |d| d.min(LINGER)));
        }
        (std::mem::take(&mut inner.device.outgoing), delay)
    }

    /// Waits for new work, or until the delay `poll` asked for has passed.
    pub async fn wait(&self, delay: Option<Duration>) {
        match delay {
            Some(delay) => {
                let _ = tokio::time::timeout(delay, self.wake.notified()).await;
            }
            None => self.wake.notified().await,
        }
    }

    pub async fn connect(&self, target: SocketAddrV4) -> io::Result<OverlayStream> {
        let mut stream = self.open(target)?;
        std::future::poll_fn(|cx| stream.poll_established(cx)).await?;
        Ok(stream)
    }

    /// Takes the connection to a port of this device that a peer opens with this packet.
    pub async fn accept(&self, port: u16, opening: &[u8]) -> io::Result<OverlayStream> {
        let mut socket = new_socket();
        socket
            .listen(port)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let handle = {
            let mut inner = self.lock();
            if inner.is_repeated_opening(opening) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            inner.device.received.push_back(opening.to_vec());
            inner.sockets.add(socket)
        };
        self.wake.notify_one();
        let mut stream = OverlayStream {
            stack: self.clone(),
            handle,
        };
        std::future::poll_fn(|cx| stream.poll_established(cx)).await?;
        Ok(stream)
    }

    fn open(&self, target: SocketAddrV4) -> io::Result<OverlayStream> {
        let mut socket = new_socket();
        let mut guard = self.lock();
        let inner = &mut *guard;
        let port = inner.free_port();
        socket
            .connect(
                inner.interface.context(),
                (*target.ip(), target.port()),
                port,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::AddrNotAvailable, e.to_string()))?;
        let handle = inner.sockets.add(socket);
        self.wake.notify_one();
        Ok(OverlayStream {
            stack: self.clone(),
            handle,
        })
    }
}

fn new_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; RECEIVE_BUFFER]),
        tcp::SocketBuffer::new(vec![0; SEND_BUFFER]),
    );
    socket.set_nagle_enabled(false);
    socket.set_keep_alive(Some(KEEP_ALIVE));
    socket.set_timeout(Some(DEAD_AFTER));
    socket.set_congestion_control(CongestionControl::Reno);
    socket
}

impl Inner {
    /// Whether a peer repeats the opening of a connection that exists. Another listening
    /// socket would take it for a new one. The answer is repeated by a timer instead.
    fn is_repeated_opening(&self, packet: &[u8]) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return true;
        };
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return true;
        };
        let from = (IpAddress::from(ip.src_addr()), tcp.src_port()).into();
        tcp.syn()
            && !tcp.ack()
            && self.sockets.iter().any(|(_, socket)| {
                let smoltcp::socket::Socket::Tcp(socket) = socket;
                socket.remote_endpoint() == Some(from)
                    && socket.local_endpoint().map(|e| e.port) == Some(tcp.dst_port())
            })
    }

    fn free_port(&mut self) -> u16 {
        loop {
            self.next_port = self.next_port.checked_add(1).unwrap_or(FIRST_LOCAL_PORT);
            let port = self.next_port;
            let in_use = self.sockets.iter().any(|(_, socket)| {
                let smoltcp::socket::Socket::Tcp(socket) = socket;
                socket.local_endpoint().is_some_and(|e| e.port == port)
            });
            if !in_use {
                return port;
            }
        }
    }
}

/// A TCP connection to an overlay address.
pub struct OverlayStream {
    stack: Stack,
    handle: SocketHandle,
}

impl OverlayStream {
    fn with<T>(&self, f: impl FnOnce(&mut tcp::Socket) -> T) -> T {
        f(self.stack.lock().sockets.get_mut(self.handle))
    }

    fn poll_established(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        self.with(|socket| match socket.state() {
            State::Listen | State::SynSent | State::SynReceived => {
                socket.register_recv_waker(cx.waker());
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            State::Closed => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            _ => Poll::Ready(Ok(())),
        })
    }
}

impl AsyncRead for OverlayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context,
        buffer: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        let result = self.with(|socket| {
            if socket.can_recv() {
                let n = socket
                    .recv_slice(buffer.initialize_unfilled())
                    .map_err(|e| io::Error::other(e.to_string()))?;
                buffer.advance(n);
                return Poll::Ready(Ok(()));
            }
            if socket.may_recv() {
                socket.register_recv_waker(cx.waker());
                return Poll::Pending;
            }
            // An orderly end leaves the socket half open. Closed means reset or dead.
            if socket.state() == State::Closed {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(()))
        });
        if result.is_ready() {
            // Reading frees buffer space, which the other side has to be told about.
            self.stack.wake.notify_one();
        }
        result
    }
}

impl AsyncWrite for OverlayStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context, data: &[u8]) -> Poll<io::Result<usize>> {
        let result = self.with(|socket| {
            if !socket.may_send() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if !socket.can_send() {
                socket.register_send_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(
                socket
                    .send_slice(data)
                    .map_err(|e| io::Error::other(e.to_string())),
            )
        });
        if result.is_ready() {
            self.stack.wake.notify_one();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        self.with(|socket| socket.close());
        self.stack.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for OverlayStream {
    fn drop(&mut self) {
        let mut inner = self.stack.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        // Both directions ended: let the last data and FIN out. Anything else is cut off.
        if !matches!(
            socket.state(),
            State::LastAck | State::Closing | State::TimeWait
        ) {
            socket.abort();
        }
        inner.closing.push((self.handle, Instant::now() + LINGER));
        drop(inner);
        self.stack.wake.notify_one();
    }
}

impl Device for Queues {
    type RxToken<'a> = Received;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Received, Outgoing<'_>)> {
        let packet = self.received.pop_front()?;
        Some((Received(packet), Outgoing(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Outgoing<'_>> {
        (self.outgoing.len() < MAX_QUEUED_PACKETS).then_some(Outgoing(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

struct Received(Vec<u8>);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Outgoing<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, f: F) -> R {
        let mut packet = vec![0; length];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn connecting_sends_a_syn_from_the_overlay_address() {
        let stack = Stack::new(DEFAULT_MTU);
        stack.set_address([100, 64, 0, 1].into());
        let stream = stack.open("100.64.0.2:80".parse().unwrap()).unwrap();
        let (sent, _) = stack.poll();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][12..20], [100, 64, 0, 1, 100, 64, 0, 2]);
        assert_eq!(sent[0][33] & 0x12, 0x02, "SYN without ACK");

        drop(stream);
        stack.poll();
        stack.poll();
        assert_eq!(stack.lock().sockets.iter().count(), 0);
    }

    #[tokio::test]
    async fn peers_connect_to_ports_that_are_served() {
        let [here, there] = [1, 2].map(|last| {
            let stack = Stack::new(DEFAULT_MTU);
            stack.set_address([100, 64, 0, last].into());
            stack
        });
        let mut connecting = there.open("100.64.0.1:8080".parse().unwrap()).unwrap();
        let opening = there.poll().0.pop_front().unwrap();
        let deliver = async {
            for _ in 0..10 {
                tokio::task::yield_now().await;
                // As if the answer had been late.
                here.receive(&opening);
                here.poll().0.iter().for_each(|p| there.receive(p));
                there.poll().0.iter().for_each(|p| here.receive(p));
            }
        };
        let (accepted, _) = tokio::join!(
            timeout(Duration::from_secs(5), here.accept(8080, &opening)),
            deliver
        );
        assert!(accepted.unwrap().is_ok());
        std::future::poll_fn(|cx| connecting.poll_established(cx))
            .await
            .unwrap();
        assert_eq!(here.lock().sockets.iter().count(), 1);
        assert!(here.accept(8080, &opening).await.is_err());

        // Nobody serves this port.
        let mut refused = there.open("100.64.0.1:8081".parse().unwrap()).unwrap();
        there.poll().0.iter().for_each(|p| here.receive(p));
        here.poll().0.iter().for_each(|p| there.receive(p));
        there.poll();
        let result = std::future::poll_fn(|cx| refused.poll_established(cx)).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }
}
