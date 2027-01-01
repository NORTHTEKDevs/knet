// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! vpnc: the client side of vpnd's own tests, with smoltcp behind the tunnel, so that the TCP
//! is not the one that is being tested.
//!
//! `vpnc wg FILE` (BoringTun) and `vpnc ovpn FILE [user password]` read a configuration file,
//! listen on a port of loopback, and say so on standard output. Each connection to that port
//! begins with one line:
//!
//!     T ip port [window]                  a TCP connection; answers ok, refused, unreachable
//!                                         or timeout, then carries bytes
//!     U ip port                           datagrams, each with two bytes of length before it
//!     P ip milliseconds                   an echo request; answers with its milliseconds
//!     G ip port bytes window seconds      asks a site for bytes; answers with JSON
//!     S ip port bytes window seconds      sends a site bytes; answers with JSON
//!     I                                   what the client has seen, as JSON
//!     X word                              a command for the tunnel

mod ovpn;
#[path = "../util.rs"]
#[allow(dead_code)]
mod util;
#[path = "../win.rs"]
#[allow(dead_code)]
mod win;

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, TrySendError, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ring::digest;
use serde_json::{Value, json};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};

use util::{Head, ICMP, ICMP6, TCP, hex, lock, random, unb64};
use win::Alarm;

/// Packets between smoltcp and the tunnel.
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        self.rx.pop_front().map(|packet| (Rx(packet), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

/// The VPN protocol of the client.
trait Tunnel: Send {
    fn begin(&mut self, outer: &mut Vec<Vec<u8>>);
    /// A packet of the server: what was in it goes to `inner`.
    fn receive(&mut self, packet: &[u8], inner: &mut VecDeque<Vec<u8>>, outer: &mut Vec<Vec<u8>>);
    fn send(&mut self, packet: &[u8], outer: &mut Vec<Vec<u8>>);
    fn tick(&mut self, outer: &mut Vec<Vec<u8>>);
    /// The addresses of this end, none while they are not known.
    fn own(&self) -> &[IpAddr];
    fn command(&mut self, word: &str, outer: &mut Vec<Vec<u8>>) -> Value;
    fn seen(&self) -> Value;
}

struct WgTunnel {
    tunn: Tunn,
    own: Vec<IpAddr>,
    buffer: Vec<u8>,
    handshakes: u64,
    /// Handshakes that the server began.
    asked: u64,
    cookies: u64,
    twice: u64,
    broken: u64,
}

impl Tunnel for WgTunnel {
    fn begin(&mut self, outer: &mut Vec<Vec<u8>>) {
        let mut buffer = [0u8; 2048];
        if let TunnResult::WriteToNetwork(packet) = self.tunn.format_handshake_initiation(&mut buffer, true) {
            outer.push(packet.to_vec());
        }
    }

    fn receive(&mut self, packet: &[u8], inner: &mut VecDeque<Vec<u8>>, outer: &mut Vec<Vec<u8>>) {
        let buffer = &mut self.buffer;
        match packet.first() {
            Some(1) => self.asked += 1,
            Some(3) => self.cookies += 1,
            _ => {}
        }
        let handshake = matches!(packet.first(), Some(1 | 2));
        let mut input = packet;
        loop {
            match self.tunn.decapsulate(None, input, buffer) {
                TunnResult::WriteToNetwork(answer) => {
                    if handshake && !input.is_empty() {
                        self.handshakes += 1;
                    }
                    outer.push(answer.to_vec());
                    input = &[];
                    continue;
                }
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => inner.push_back(packet.to_vec()),
                TunnResult::Err(WireGuardError::DuplicateCounter) => self.twice += 1,
                TunnResult::Err(_) => self.broken += 1,
                TunnResult::Done => {}
            }
            return;
        }
    }

    fn send(&mut self, packet: &[u8], outer: &mut Vec<Vec<u8>>) {
        if let TunnResult::WriteToNetwork(sealed) = self.tunn.encapsulate(packet, &mut self.buffer) {
            outer.push(sealed.to_vec());
        }
    }

    fn tick(&mut self, outer: &mut Vec<Vec<u8>>) {
        let mut buffer = [0u8; 2048];
        if let TunnResult::WriteToNetwork(packet) = self.tunn.update_timers(&mut buffer) {
            outer.push(packet.to_vec());
        }
    }

    fn own(&self) -> &[IpAddr] {
        &self.own
    }

    fn command(&mut self, word: &str, outer: &mut Vec<Vec<u8>>) -> Value {
        match word {
            "handshake" => self.begin(outer),
            _ => return json!({"error": "handshake is all there is"}),
        }
        json!({})
    }

    fn seen(&self) -> Value {
        json!({"up": self.tunn.time_since_last_handshake().is_some(), "handshakes": self.handshakes, "asked": self.asked, "cookies": self.cookies, "twice": self.twice, "broken": self.broken})
    }
}

/// The lines of a WireGuard configuration file.
fn read_conf(path: &str) -> HashMap<String, String> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{path}: {error}"));
    text.lines().filter_map(|line| line.split_once('=')).map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_string())).collect()
}

fn key(text: &str) -> [u8; 32] {
    unb64(text).and_then(|bytes| bytes.try_into().ok()).expect("a key")
}

/// Sends packets; those of one size go together.
fn send_all(socket: &UdpSocket, server: SocketAddr, packets: &Receiver<Vec<Vec<u8>>>) {
    let mut data = Vec::with_capacity(64000);
    while let Ok(packets) = packets.recv() {
        let mut size = 0;
        for packet in packets {
            if !data.is_empty() && (packet.len() > size || data.len() % size != 0 || data.len() + packet.len() > 60000) {
                let _ = win::send_segments(socket, &data, size, server);
                data.clear();
            }
            if data.is_empty() {
                size = packet.len();
            }
            data.extend_from_slice(&packet);
        }
        if !data.is_empty() {
            let _ = win::send_segments(socket, &data, size, server);
            data.clear();
        }
    }
}

/// The same over TCP, where before each packet stands its length.
fn send_stream(mut stream: &TcpStream, packets: &Receiver<Vec<Vec<u8>>>) {
    let mut data = Vec::with_capacity(1 << 17);
    while let Ok(first) = packets.recv() {
        data.clear();
        for packet in first.into_iter().chain(packets.try_iter().take(8).flatten()) {
            data.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            data.extend_from_slice(&packet);
        }
        if stream.write_all(&data).is_err() {
            return;
        }
    }
}

/// Puts what comes from the server where the engine finds it.
fn receive(mut read: impl FnMut(&mut Vec<Vec<u8>>) -> bool, packets: &Mutex<Vec<Vec<u8>>>, alarm: &Alarm) {
    let mut got = Vec::new();
    while read(&mut got) {
        if !got.is_empty() {
            lock(packets).append(&mut got);
            alarm.ring();
        }
        // No more than the engine can take: over TCP the server is to feel it.
        while lock(packets).len() > 4096 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

enum Job {
    /// Bytes both ways between a local connection and one in the tunnel.
    Tcp { handle: SocketHandle, from: Receiver<Vec<u8>>, to: Option<SyncSender<Vec<u8>>>, status: Option<Sender<String>>, rest: Vec<u8>, ended: bool, limit: Instant },
    Udp { handle: SocketHandle, peer: IpEndpoint, from: Receiver<Vec<u8>>, to: Sender<Vec<u8>>, done: bool },
    Get { handle: SocketHandle, ask: String, want: u64, got: u64, hash: digest::Context, start: Instant, first: Option<Instant>, limit: Instant, status: Sender<String> },
    Put { handle: SocketHandle, ask: String, want: u64, sent: u64, hash: digest::Context, start: Instant, answer: Vec<u8>, limit: Instant, status: Sender<String> },
}

enum Ask {
    Tcp { to: SocketAddr, window: usize, from: Receiver<Vec<u8>>, back: SyncSender<Vec<u8>>, status: Sender<String> },
    Udp { to: SocketAddr, from: Receiver<Vec<u8>>, back: Sender<Vec<u8>> },
    Ping { to: IpAddr, limit: Duration, status: Sender<String> },
    Bulk { get: bool, to: SocketAddr, bytes: u64, window: usize, limit: Duration, status: Sender<String> },
    Seen(Sender<String>),
    Command(String, Sender<String>),
}

/// The bytes that a bulk sender sends: a block that looks random, again and again.
fn block() -> Vec<u8> {
    let mut dice = util::Dice::new(77);
    (0..131072).flat_map(|_| dice.next().to_le_bytes()).collect()
}

struct Engine {
    tunnel: Box<dyn Tunnel>,
    sender: SyncSender<Vec<Vec<u8>>>,
    queue: Queue,
    iface: Interface,
    sockets: SocketSet<'static>,
    jobs: Vec<Job>,
    pings: Vec<(IpAddr, u16, Instant, Instant, Sender<String>)>,
    own: Vec<IpAddr>,
    port: u16,
    ping: u16,
    started: Instant,
    /// ICMP errors that have come: what they say, and the packet they are about.
    errors: Vec<(String, SocketAddr, SocketAddr)>,
    outer_in: u64,
    outer_out: u64,
    largest_in: usize,
    /// The window scale a site told of last, and the largest window since.
    scale: u8,
    window: u64,
    block: Vec<u8>,
}

impl Engine {
    fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.started.elapsed().as_micros() as i64)
    }

    fn next_port(&mut self) -> u16 {
        self.port = if self.port >= 65000 { 20000 } else { self.port + 1 };
        self.port
    }

    fn own(&self, like: IpAddr) -> Option<IpAddr> {
        self.own.iter().copied().find(|ip| ip.is_ipv4() == like.is_ipv4())
    }

    /// Takes the addresses of this end.
    fn settle(&mut self, own: Vec<IpAddr>) {
        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            for ip in &own {
                let _ = addrs.push(IpCidr::new(IpAddress::from(*ip), if ip.is_ipv4() { 32 } else { 128 }));
            }
        });
        for ip in &own {
            let _ = match ip {
                IpAddr::V4(ip) => self.iface.routes_mut().add_default_ipv4_route(*ip).map(|_| ()),
                IpAddr::V6(ip) => self.iface.routes_mut().add_default_ipv6_route(*ip).map(|_| ()),
            };
        }
        self.own = own;
    }

    fn connect(&mut self, to: SocketAddr, window: usize) -> SocketHandle {
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; window]), tcp::SocketBuffer::new(vec![0; window]));
        socket.set_congestion_control(tcp::CongestionControl::Reno);
        socket.set_nagle_enabled(false);
        let port = self.next_port();
        let _ = socket.connect(self.iface.context(), (IpAddress::from(to.ip()), to.port()), port);
        self.sockets.add(socket)
    }

    fn ask(&mut self, ask: Ask, outer: &mut Vec<Vec<u8>>) {
        let now = Instant::now();
        match ask {
            Ask::Tcp { to, window, from, back, status } => {
                let handle = self.connect(to, window);
                self.jobs.push(Job::Tcp { handle, from, to: Some(back), status: Some(status), rest: Vec::new(), ended: false, limit: now + Duration::from_secs(10) });
            }
            Ask::Udp { to, from, back } => {
                let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4096], vec![0; 4 << 20]);
                let mut socket = udp::Socket::new(buffer(), buffer());
                let port = self.next_port();
                let _ = socket.bind(port);
                let handle = self.sockets.add(socket);
                self.jobs.push(Job::Udp { handle, peer: IpEndpoint::new(IpAddress::from(to.ip()), to.port()), from, to: back, done: false });
            }
            Ask::Ping { to, limit, status } => {
                let Some(own) = self.own(to) else { return };
                self.ping = self.ping.wrapping_add(1);
                let ask = util::echo_request(own, to, self.ping);
                self.pings.push((to, self.ping, now, now + limit, status));
                self.tunnel.send(&ask, outer);
            }
            Ask::Bulk { get, to, bytes, window, limit, status } => {
                let handle = self.connect(to, window);
                let hash = digest::Context::new(&digest::SHA256);
                let limit = now + limit;
                self.jobs.push(if get {
                    Job::Get { handle, ask: format!("GET {bytes}\n"), want: bytes, got: 0, hash, start: now, first: None, limit, status }
                } else {
                    Job::Put { handle, ask: format!("PUT {bytes}\n"), want: bytes, sent: 0, hash, start: now, answer: Vec::new(), limit, status }
                });
            }
            Ask::Seen(status) => {
                let mut seen = self.tunnel.seen();
                let map = seen.as_object_mut().expect("an object");
                map.insert("outer_in".into(), json!(self.outer_in));
                map.insert("outer_out".into(), json!(self.outer_out));
                map.insert("largest_in".into(), json!(self.largest_in));
                map.insert("window".into(), json!(self.window));
                map.insert("errors".into(), json!(self.errors.iter().map(|(what, _, to)| format!("{what} {to}")).collect::<Vec<_>>()));
                let _ = status.send(seen.to_string());
            }
            Ask::Command(word, status) => {
                let answer = self.tunnel.command(&word, outer);
                let _ = status.send(answer.to_string());
            }
        }
    }

    /// Looks at a packet out of the tunnel before smoltcp does.
    fn look(&mut self, packet: &[u8]) {
        let Some(head) = Head::parse(packet) else { return };
        if head.proto == TCP && head.len >= head.at + 20 {
            self.look_tcp(&packet[head.at..head.len]);
        }
        if !matches!(head.proto, ICMP | ICMP6) || head.len < head.at + 8 {
            return;
        }
        let body = &packet[head.at..head.len];
        match (head.proto, body[0]) {
            (ICMP, 0) | (ICMP6, 129) => {
                let number = u16::from_be_bytes([body[6], body[7]]);
                if let Some(at) = self.pings.iter().position(|(to, n, ..)| *to == head.src && *n == number) {
                    let (_, _, sent, _, status) = self.pings.remove(at);
                    let _ = status.send(format!("{:.2}", sent.elapsed().as_secs_f64() * 1000.0));
                }
            }
            (ICMP, 3) | (ICMP6, 1) => {
                // The quoted packet is cut short: its own length says more than there is.
                let mut quote = body[8..].to_vec();
                let len = quote.len() as u16;
                if quote[0] >> 4 == 4 {
                    quote[2..4].copy_from_slice(&len.to_be_bytes());
                } else {
                    quote[4..6].copy_from_slice(&(len - 40).to_be_bytes());
                }
                if let Some(about) = Head::parse(&quote)
                    && let Some((from, to)) = about.ports(&quote)
                {
                    self.errors.push((format!("{}/{} from {}", body[0], body[1], head.src), SocketAddr::new(about.src, from), SocketAddr::new(about.dst, to)));
                }
            }
            _ => {}
        }
    }

    fn look_tcp(&mut self, segment: &[u8]) {
        let window = u64::from(u16::from_be_bytes([segment[14], segment[15]]));
        if segment[13] & 2 == 0 {
            self.window = self.window.max(window << self.scale);
            return;
        }
        (self.scale, self.window) = (0, window);
        let mut options = segment.get(20..usize::from(segment[12] >> 4) * 4).unwrap_or(&[]);
        while let [kind, rest @ ..] = options {
            options = match (kind, rest) {
                (0, _) => return,
                (1, _) => rest,
                (3, [3, scale, rest @ ..]) => {
                    self.scale = (*scale).min(14);
                    rest
                }
                (_, [len, ..]) if *len >= 2 => options.get(usize::from(*len)..).unwrap_or(&[]),
                _ => return,
            };
        }
    }

    /// Whether an ICMP error has come about the connection of this socket.
    fn unreachable(&self, handle: SocketHandle) -> bool {
        let socket = self.sockets.get::<tcp::Socket>(handle);
        let Some(local) = socket.local_endpoint() else { return false };
        self.errors.iter().any(|(_, from, _)| from.port() == local.port)
    }

    fn work(&mut self) {
        let now = Instant::now();
        let mut at = 0;
        while at < self.jobs.len() {
            let mut job = self.jobs.swap_remove(at);
            let handle = match &job {
                Job::Tcp { handle, .. } | Job::Udp { handle, .. } | Job::Get { handle, .. } | Job::Put { handle, .. } => *handle,
            };
            if self.step(&mut job, now) {
                self.jobs.push(job);
                let last = self.jobs.len() - 1;
                self.jobs.swap(at, last);
                at += 1;
            } else {
                self.sockets.remove(handle);
            }
        }
        self.pings.retain(|(_, _, _, limit, status)| {
            let waits = now < *limit;
            if !waits {
                let _ = status.send("none".into());
            }
            waits
        });
    }

    /// Moves a job on; false once it is done.
    fn step(&mut self, job: &mut Job, now: Instant) -> bool {
        match job {
            Job::Tcp { handle, from, to, status, rest, ended, limit } => {
                let unreachable = status.is_some() && self.unreachable(*handle);
                let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
                if let Some(waiting) = status {
                    let word = match socket.state() {
                        tcp::State::SynSent if unreachable => "unreachable",
                        tcp::State::SynSent if now < *limit => return true,
                        tcp::State::SynSent => "timeout",
                        tcp::State::Closed => "refused",
                        _ => "ok",
                    };
                    let _ = waiting.send(word.into());
                    *status = None;
                    if word != "ok" {
                        socket.abort();
                        return false;
                    }
                }
                while socket.can_send() && !*ended {
                    if rest.is_empty() {
                        match from.try_recv() {
                            Ok(more) => *rest = more,
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                *ended = true;
                                socket.close();
                                break;
                            }
                        }
                    }
                    let sent = socket.send_slice(rest).unwrap_or(0);
                    rest.drain(..sent);
                }
                if let Some(back) = to {
                    while socket.can_recv() {
                        let piece = socket.peek(65536).map(<[u8]>::to_vec).unwrap_or_default();
                        let len = piece.len();
                        match back.try_send(piece) {
                            Ok(()) => {
                                let _ = socket.recv(|data| (len.min(data.len()), ()));
                            }
                            Err(TrySendError::Full(_)) => break,
                            Err(TrySendError::Disconnected(_)) => {
                                socket.abort();
                                return false;
                            }
                        }
                    }
                    if !socket.may_recv() && !socket.can_recv() {
                        *to = None;
                    }
                }
                if socket.state() == tcp::State::Closed {
                    return false;
                }
                !(*ended && to.is_none() && matches!(socket.state(), tcp::State::TimeWait))
            }
            Job::Udp { handle, peer, from, to, done } => {
                let socket = self.sockets.get_mut::<udp::Socket>(*handle);
                while socket.can_send() && !*done {
                    match from.try_recv() {
                        Ok(data) => {
                            let _ = socket.send_slice(&data, *peer);
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => *done = true,
                    }
                }
                while let Ok((data, _)) = socket.recv() {
                    if to.send(data.to_vec()).is_err() {
                        return false;
                    }
                }
                !*done
            }
            Job::Get { handle, ask, want, got, hash, start, first, limit, status } => {
                let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
                if !ask.is_empty() && socket.can_send() {
                    let _ = socket.send_slice(ask.as_bytes());
                    ask.clear();
                }
                while socket.can_recv() {
                    first.get_or_insert(now);
                    *got += socket
                        .recv(|data| {
                            hash.update(data);
                            (data.len(), data.len() as u64)
                        })
                        .unwrap_or(0);
                }
                let closed = ask.is_empty() && !socket.may_recv() && !socket.can_recv() && socket.state() != tcp::State::SynSent;
                if *got < *want && !closed && now < *limit {
                    return true;
                }
                let answer = json!({"bytes": *got, "seconds": start.elapsed().as_secs_f64(), "first": first.map(|first| (first - *start).as_secs_f64()), "sha256": hex(hash.clone().finish().as_ref())});
                let _ = status.send(answer.to_string());
                socket.abort();
                false
            }
            Job::Put { handle, ask, want, sent, hash, start, answer, limit, status } => {
                let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
                if !ask.is_empty() && socket.can_send() {
                    let _ = socket.send_slice(ask.as_bytes());
                    ask.clear();
                }
                while ask.is_empty() && socket.can_send() && *sent < *want {
                    let from = (*sent % self.block.len() as u64) as usize;
                    let most = (self.block.len() - from).min((*want - *sent) as usize);
                    let took = socket.send_slice(&self.block[from..from + most]).unwrap_or(0);
                    hash.update(&self.block[from..from + took]);
                    *sent += took as u64;
                    if took == 0 {
                        break;
                    }
                    if *sent == *want {
                        socket.close();
                    }
                }
                while socket.can_recv() {
                    let _ = socket.recv(|data| {
                        answer.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
                let closed = ask.is_empty() && !socket.may_recv() && !socket.can_recv() && socket.state() != tcp::State::SynSent;
                if !answer.ends_with(b"\n") && !closed && now < *limit {
                    return true;
                }
                let said = String::from_utf8_lossy(answer).trim().to_string();
                let answer = json!({"bytes": *sent, "seconds": start.elapsed().as_secs_f64(), "sha256": hex(hash.clone().finish().as_ref()), "answer": said});
                let _ = status.send(answer.to_string());
                socket.abort();
                false
            }
        }
    }

    /// Hands packets to the thread that sends.
    fn flush(&mut self, outer: &mut Vec<Vec<u8>>) {
        if !outer.is_empty() {
            self.outer_out += outer.len() as u64;
            let _ = self.sender.send(std::mem::take(outer));
        }
    }

    fn run(mut self, asks: &Receiver<Ask>, packets: &Mutex<Vec<Vec<u8>>>, alarm: &Alarm) {
        let mut outer = Vec::new();
        self.tunnel.begin(&mut outer);
        let mut tick = Instant::now();
        loop {
            while let Ok(ask) = asks.try_recv() {
                self.ask(ask, &mut outer);
            }
            let got = std::mem::take(&mut *lock(packets));
            for packet in &got {
                self.outer_in += 1;
                self.largest_in = self.largest_in.max(packet.len());
                let before = self.queue.rx.len();
                self.tunnel.receive(packet, &mut self.queue.rx, &mut outer);
                for at in before..self.queue.rx.len() {
                    let packet = std::mem::take(&mut self.queue.rx[at]);
                    self.look(&packet);
                    self.queue.rx[at] = packet;
                }
            }
            if self.own != self.tunnel.own() {
                self.settle(self.tunnel.own().to_vec());
            }
            let now = self.now();
            self.iface.poll(now, &mut self.queue, &mut self.sockets);
            self.work();
            let now = self.now();
            self.iface.poll(now, &mut self.queue, &mut self.sockets);
            while let Some(packet) = self.queue.tx.pop_front() {
                self.tunnel.send(&packet, &mut outer);
            }
            if Instant::now() >= tick {
                self.tunnel.tick(&mut outer);
                tick = Instant::now() + Duration::from_millis(50);
            }
            self.flush(&mut outer);
            let now = self.now();
            let idle = self.iface.poll_delay(now, &self.sockets).map_or(Duration::from_millis(50), |wait| Duration::from_micros(wait.total_micros()));
            // Jobs that wait for the other side of a channel are looked at every few milliseconds.
            let most = if self.jobs.is_empty() && self.pings.is_empty() { 50 } else { 5 };
            alarm.wait(idle.min(Duration::from_millis(most)));
        }
    }
}

fn local(stream: TcpStream, asks: &Sender<Ask>, alarm: &Arc<Alarm>) -> Option<()> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::with_capacity(65536, stream.try_clone().ok()?);
    let mut writer = stream;
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |at: usize, other: u64| words.get(at).and_then(|word| word.parse::<u64>().ok()).unwrap_or(other);
    let to = || Some(SocketAddr::new(words.get(1)?.parse().ok()?, words.get(2)?.parse().ok()?));
    let (status, answer) = channel();
    let send = |ask: Ask| {
        let _ = asks.send(ask);
        alarm.ring();
    };
    match *words.first()? {
        "T" => {
            let (up, from) = sync_channel::<Vec<u8>>(8);
            let (back, down) = sync_channel::<Vec<u8>>(64);
            send(Ask::Tcp { to: to()?, window: number(3, 262_144) as usize, from, back, status });
            let word = answer.recv().ok()?;
            writeln!(writer, "{word}").ok()?;
            if word != "ok" {
                return None;
            }
            let bell = alarm.clone();
            let mut other = writer.try_clone().ok()?;
            std::thread::spawn(move || {
                while let Ok(piece) = down.recv() {
                    if other.write_all(&piece).is_err() {
                        return;
                    }
                    bell.ring();
                }
                let _ = other.shutdown(Shutdown::Write);
            });
            let mut buffer = vec![0u8; 65536];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(len) => up.send(buffer[..len].to_vec()).ok()?,
                }
                alarm.ring();
            }
            drop(up);
            alarm.ring();
        }
        "U" => {
            let (up, from) = channel();
            let (back, down) = channel::<Vec<u8>>();
            send(Ask::Udp { to: to()?, from, back });
            let mut other = writer.try_clone().ok()?;
            std::thread::spawn(move || {
                while let Ok(data) = down.recv() {
                    let mut framed = (data.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&data);
                    if other.write_all(&framed).is_err() {
                        return;
                    }
                }
            });
            loop {
                let mut len = [0u8; 2];
                if reader.read_exact(&mut len).is_err() {
                    break;
                }
                let mut data = vec![0u8; usize::from(u16::from_be_bytes(len))];
                reader.read_exact(&mut data).ok()?;
                up.send(data).ok()?;
                alarm.ring();
            }
            drop(up);
            alarm.ring();
        }
        "P" => {
            send(Ask::Ping { to: words.get(1)?.parse().ok()?, limit: Duration::from_millis(number(2, 2000)), status });
            writeln!(writer, "{}", answer.recv().ok()?).ok()?;
        }
        word @ ("G" | "S") => {
            let limit = Duration::from_secs(number(5, 30));
            send(Ask::Bulk { get: word == "G", to: to()?, bytes: number(3, 1), window: number(4, 262_144) as usize, limit, status });
            writeln!(writer, "{}", answer.recv().ok()?).ok()?;
        }
        "I" => {
            send(Ask::Seen(status));
            writeln!(writer, "{}", answer.recv().ok()?).ok()?;
        }
        "X" => {
            send(Ask::Command(words.get(1)?.to_string(), status));
            writeln!(writer, "{}", answer.recv().ok()?).ok()?;
        }
        _ => {}
    }
    Some(())
}

fn main() {
    util::all_or_nothing();
    win::fine_timers();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (tunnel, server, stream, mtu): (Box<dyn Tunnel>, SocketAddr, bool, usize) = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["wg", file] => {
            let conf = read_conf(file);
            let private = StaticSecret::from(key(&conf["privatekey"]));
            let public = PublicKey::from(key(&conf["publickey"]));
            let index = u32::from_le_bytes(random()) >> 8;
            let tunn = Tunn::new(private, public, conf.get("presharedkey").map(|psk| key(psk)), None, index, None);
            let own = conf["address"].split(',').filter_map(|text| text.trim().split('/').next()?.parse().ok()).collect();
            let tunnel = WgTunnel { tunn, own, buffer: vec![0; 65536 + 256], handshakes: 0, asked: 0, cookies: 0, twice: 0, broken: 0 };
            (Box::new(tunnel), conf["endpoint"].parse().expect("an address"), false, conf.get("mtu").and_then(|text| text.parse().ok()).unwrap_or(1420))
        }
        ["ovpn", file, ref user @ ..] => {
            let profile = ovpn::Profile::read(file);
            let user = if let [name, word] = user { Some((name.to_string(), word.to_string())) } else { None };
            (Box::new(ovpn::OvpnTunnel::new(&profile, user)), profile.server(), profile.stream(), 1500)
        }
        _ => {
            eprintln!("vpnc wg FILE\nvpnc ovpn FILE [user password]");
            std::process::exit(2);
        }
    };

    let alarm = Alarm::new();
    let packets = Arc::new(Mutex::new(Vec::new()));
    let (asks, todo) = channel();
    let (sender, to_send) = sync_channel(64);
    let (into, bell) = (packets.clone(), alarm.clone());
    if stream {
        let stream = TcpStream::connect(server).expect("a server");
        let _ = stream.set_nodelay(true);
        let mut other = stream.try_clone().expect("a second handle");
        std::thread::spawn(move || send_stream(&stream, &to_send));
        std::thread::spawn(move || {
            let mut data = vec![0u8; 1 << 18];
            let mut have = 0;
            let read = |got: &mut Vec<Vec<u8>>| {
                have += match other.read(&mut data[have..]) {
                    Ok(0) | Err(_) => return false,
                    Ok(len) => len,
                };
                let mut at = 0;
                while let Some((size, rest)) = data[at..have].split_first_chunk::<2>()
                    && let Some(packet) = rest.get(..usize::from(u16::from_be_bytes(*size)))
                {
                    got.push(packet.to_vec());
                    at += 2 + packet.len();
                }
                data.copy_within(at..have, 0);
                have -= at;
                true
            };
            receive(read, &into, &bell);
        });
    } else {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let both = socket2::SockRef::from(&socket);
        let _ = both.set_recv_buffer_size(8 << 20);
        let _ = both.set_send_buffer_size(4 << 20);
        win::ignore_unreachable(&socket);
        socket.set_nonblocking(true).expect("a socket that does not wait");
        let socket = Arc::new(socket);
        let from = socket.clone();
        std::thread::spawn(move || send_all(&socket, server, &to_send));
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; 65536];
            let read = |got: &mut Vec<Vec<u8>>| {
                win::wait_readable(&from, 1000);
                while got.len() < 128
                    && let Ok((len, _)) = from.recv_from(&mut buffer)
                {
                    got.push(buffer[..len].to_vec());
                }
                true
            };
            receive(read, &into, &bell);
        });
    }

    let mut queue = Queue { rx: VecDeque::new(), tx: VecDeque::new(), mtu };
    let iface = Interface::new(Config::new(HardwareAddress::Ip), &mut queue, smoltcp::time::Instant::from_micros(0));
    let engine = Engine {
        tunnel,
        sender,
        queue,
        iface,
        sockets: SocketSet::new(Vec::new()),
        jobs: Vec::new(),
        pings: Vec::new(),
        own: Vec::new(),
        port: 20000 + u16::from_le_bytes(random()) % 20000,
        ping: 0,
        started: Instant::now(),
        errors: Vec::new(),
        outer_in: 0,
        outer_out: 0,
        largest_in: 0,
        scale: 0,
        window: 0,
        block: block(),
    };
    {
        let alarm = alarm.clone();
        std::thread::spawn(move || {
            engine.run(&todo, &packets, &alarm);
        });
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    println!("{}", json!({"event": "ready", "port": listener.local_addr().expect("an address").port()}));
    // Whoever started this program holds its input open: with it, the program ends.
    std::thread::spawn(|| {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        std::process::exit(0);
    });
    for stream in listener.incoming().flatten() {
        let (asks, alarm) = (asks.clone(), alarm.clone());
        std::thread::spawn(move || local(stream, &asks, &alarm));
    }
}
