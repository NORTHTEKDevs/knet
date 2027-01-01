// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The outside of the server: the sockets clients talk to, the way back to each of them, and
//! the trouble on both ways.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tokio::sync::mpsc::UnboundedSender;

use crate::trouble::Link;
use crate::win;

/// How many bytes may wait for the TCP connection of one client before the server drops what
/// comes for it out of the network inside; and how many end the connection.
const STREAM_QUEUE: usize = 1 << 20;
const STREAM_MOST: usize = 64 << 20;

/// A client of OpenVPN over TCP: what goes there is written by a task of its own.
pub struct Stream {
    pub number: u64,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    queue: UnboundedSender<Vec<u8>>,
    waiting: Arc<AtomicUsize>,
    closed: AtomicBool,
}

impl Stream {
    pub fn new(peer: SocketAddr, local: SocketAddr, queue: UnboundedSender<Vec<u8>>, waiting: Arc<AtomicUsize>) -> Stream {
        static NUMBER: AtomicU64 = AtomicU64::new(1);
        Stream { number: NUMBER.fetch_add(1, Ordering::Relaxed), peer, local, queue, waiting, closed: AtomicBool::new(false) }
    }

    /// Sends packets of `size` bytes each, the last may be shorter.
    fn send(&self, data: &[u8], size: usize) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        if self.waiting.load(Ordering::Relaxed) > STREAM_MOST {
            return self.close();
        }
        let mut framed = Vec::with_capacity(data.len() + 2 * data.len().div_ceil(size));
        for packet in data.chunks(size) {
            framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            framed.extend_from_slice(packet);
        }
        self.waiting.fetch_add(framed.len(), Ordering::Relaxed);
        let _ = self.queue.send(framed);
    }

    /// Ends the connection once what waits is written: an empty piece says so.
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = self.queue.send(Vec::new());
        }
    }
}

/// How packets get to a client.
#[derive(Clone)]
pub enum Via {
    Udp { socket: Arc<UdpSocket>, peer: SocketAddr, local: SocketAddr },
    Tcp(Arc<Stream>),
}

impl PartialEq for Via {
    fn eq(&self, other: &Via) -> bool {
        match (self, other) {
            (Via::Udp { peer: a, local: b, .. }, Via::Udp { peer: c, local: d, .. }) => a == c && b == d,
            (Via::Tcp(a), Via::Tcp(b)) => a.number == b.number,
            _ => false,
        }
    }
}

impl Via {
    pub fn peer(&self) -> SocketAddr {
        match self {
            Via::Udp { peer, .. } => *peer,
            Via::Tcp(stream) => stream.peer,
        }
    }

    pub fn is_stream(&self) -> bool {
        matches!(self, Via::Tcp(_))
    }

    /// Sends a packet, or several of `size` bytes each, past all trouble.
    fn send_now(&self, data: &[u8], size: usize) {
        match self {
            Via::Udp { socket, peer, .. } => {
                let _ = win::send_segments(socket, data, size, *peer);
            }
            Via::Tcp(stream) => stream.send(data, size),
        }
    }

    pub fn close(&self) {
        if let Via::Tcp(stream) = self {
            stream.close();
        }
    }
}

impl std::fmt::Display for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", if self.is_stream() { "tcp" } else { "udp" }, self.peer())
    }
}

/// As much as one call may hand to the system in datagrams of one size.
const TOGETHER: usize = 60_000;

/// Packets on their way out, in the order they were put in. Those of one size to one client
/// go together.
pub struct Out<'a> {
    link: &'a Link,
    via: Option<Via>,
    size: usize,
    data: Vec<u8>,
    /// The last packet was shorter: nothing may follow it in the same call.
    ended: bool,
}

impl<'a> Out<'a> {
    pub fn new(link: &'a Link) -> Out<'a> {
        Out { link, via: None, size: 0, data: Vec::with_capacity(TOGETHER + 2000), ended: false }
    }

    pub fn send(&mut self, via: &Via, packet: &[u8]) {
        if packet.is_empty() || !self.link.pass(via, packet) {
            return;
        }
        self.put(via, packet);
    }

    /// Whether a client over TCP cannot take more now. A real server would find the buffer of
    /// the connection full, and would drop what comes for the client.
    pub fn full(&self, via: &Via) -> bool {
        match via {
            Via::Udp { .. } => false,
            Via::Tcp(stream) => stream.waiting.load(Ordering::Relaxed) > STREAM_QUEUE || self.link.full(),
        }
    }

    fn put(&mut self, via: &Via, packet: &[u8]) {
        let fits = !self.ended && packet.len() <= self.size && self.data.len() + packet.len() <= TOGETHER && self.via.as_ref() == Some(via);
        if !fits {
            self.flush();
            self.via = Some(via.clone());
            self.size = packet.len();
        }
        self.ended = packet.len() < self.size;
        self.data.extend_from_slice(packet);
    }

    pub fn flush(&mut self) {
        if let Some(via) = self.via.take() {
            via.send_now(&self.data, self.size);
        }
        self.data.clear();
        self.ended = false;
        self.size = 0;
    }

    /// Takes packets that have waited on the link, past the link.
    pub fn late(&mut self, packets: Vec<(Via, Vec<u8>)>) {
        for (via, packet) in packets {
            self.put(&via, &packet);
        }
        self.flush();
    }
}

impl Drop for Out<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// A UDP socket for clients, with big buffers.
pub fn udp_socket(at: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(at)?;
    let both = socket2::SockRef::from(&socket);
    both.set_recv_buffer_size(8 << 20)?;
    both.set_send_buffer_size(4 << 20)?;
    socket.set_nonblocking(true)?;
    win::ignore_unreachable(&socket);
    Ok(socket)
}

/// Whether the server may be reached from elsewhere: it never may.
pub fn loopback_only(at: SocketAddr) -> Result<SocketAddr, String> {
    let loopback = match at.ip() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    };
    if loopback { Ok(at) } else { Err(format!("{at} is not on loopback")) }
}
