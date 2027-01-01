// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! The inside of the tunnel: a TCP/IP stack that takes every destination, and real sockets on
//! this PC behind it. A SYN to 127.77.1.5:80 is answered only once this program has a
//! connection to 127.77.1.5:80 of its own; a refusal there is a refusal in the tunnel.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Waker};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tcpip::{Clock, Datagram, Interface, Port, Received, Reject, Route, Stack};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;

use crate::facts::{Conn, Facts, Open};
use crate::names::Names;
use crate::util::{self, Head, Net, TCP, UDP, Why, lock};
use crate::win;

/// Flows of UDP that may be open at once, and how long a silent one stays.
const FLOWS: usize = 4096;
const FLOW_IDLE: Duration = Duration::from_secs(90);

/// What becomes of packets to a destination.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    Real(SocketAddr),
    Refuse,
    Away(Why),
    Silent,
}

fn verdict(word: &str) -> Result<Verdict, String> {
    Ok(match word {
        "refuse" => Verdict::Refuse,
        "unreachable" | "host" => Verdict::Away(Why::Host),
        "network" => Verdict::Away(Why::Network),
        "prohibited" => Verdict::Away(Why::Prohibited),
        "silent" => Verdict::Silent,
        _ => return Err(format!("{word}: a destination is real, refuse, unreachable, network, prohibited or silent")),
    })
}

struct Ways {
    /// Where real connections may go at all: on loopback and nowhere else.
    allow: Vec<Net>,
    /// What tests have said about destinations; the first one that fits counts. `None` is real.
    said: Vec<(Net, Option<u16>, Option<Verdict>)>,
    /// Destinations that stand for others: 1.1.1.1:853 for a site on loopback.
    map: HashMap<(IpAddr, Option<u16>), (IpAddr, Option<u16>)>,
    other: Verdict,
}

/// Where packets of clients go.
pub struct Rules {
    ways: Mutex<Ways>,
    /// Whether echo requests are answered.
    pub echo: AtomicBool,
}

/// An address with or without a port: `1.1.1.1:853`, `1.1.1.1`, `[fd00::1]:80`.
fn end(text: &str) -> Option<(IpAddr, Option<u16>)> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some((ip, None));
    }
    text.parse::<SocketAddr>().ok().map(|at| (at.ip(), Some(at.port())))
}

impl Rules {
    pub fn new() -> Rules {
        let allow = vec![Net::parse("127.77.0.0/16").expect("a network")];
        Rules { ways: Mutex::new(Ways { allow, said: Vec::new(), map: HashMap::new(), other: Verdict::Away(Why::Host) }), echo: AtomicBool::new(true) }
    }

    /// Lets clients reach one more network, which has to be on loopback.
    pub fn allow(&self, text: &str) -> Result<(), String> {
        let net = Net::parse(text).ok_or(format!("{text} is no network"))?;
        if net.len < 8 || !Net::parse("127.0.0.0/8").expect("a network").contains(net.addr) {
            return Err(format!("{text} is not on loopback"));
        }
        lock(&self.ways).allow.push(net);
        Ok(())
    }

    /// `from` stands for `to`; a `to` that is empty ends that.
    pub fn map(&self, from: &str, to: &str) -> Result<(), String> {
        let source = end(from).ok_or(format!("{from} is no address"))?;
        let mut ways = lock(&self.ways);
        if to.is_empty() {
            ways.map.remove(&source);
        } else {
            ways.map.insert(source, end(to).ok_or(format!("{to} is no address"))?);
        }
        Ok(())
    }

    /// What happens to `target`, such as 127.77.3.0/24, 127.77.3.1:80 or 0.0.0.0/0.
    pub fn say(&self, target: &str, what: &str) -> Result<(), String> {
        let (net, port) = match end(target) {
            Some((ip, port)) => (Net { addr: ip, len: if ip.is_ipv4() { 32 } else { 128 } }, port),
            None => (Net::parse(target).ok_or(format!("{target} is no destination"))?, None),
        };
        let what = if what == "real" { None } else { Some(verdict(what)?) };
        let mut ways = lock(&self.ways);
        ways.said.retain(|(other, at, _)| (*other, *at) != (net, port));
        ways.said.insert(0, (net, port, what));
        Ok(())
    }

    pub fn forget(&self) {
        let mut ways = lock(&self.ways);
        ways.said.clear();
        ways.other = Verdict::Away(Why::Host);
    }

    pub fn others(&self, what: &str) -> Result<(), String> {
        lock(&self.ways).other = verdict(what)?;
        Ok(())
    }

    pub fn decide(&self, to: SocketAddr) -> Verdict {
        let ways = lock(&self.ways);
        let (ip, port) = (to.ip(), to.port());
        for (net, at, what) in &ways.said {
            if net.contains(ip) && at.is_none_or(|at| at == port) {
                match what {
                    Some(what) => return *what,
                    None => break,
                }
            }
        }
        let mapped = ways.map.get(&(ip, Some(port))).or_else(|| ways.map.get(&(ip, None)));
        let (ip, port) = mapped.map_or((ip, port), |(ip, at)| (*ip, at.unwrap_or(port)));
        // The last 32 bits of an IPv6 address name a site: fd77::127.77.1.5.
        let ip = match ip {
            IpAddr::V6(v6) => {
                let o = v6.octets();
                IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            }
            v4 => v4,
        };
        if ways.allow.iter().any(|net| net.contains(ip)) { Verdict::Real(SocketAddr::new(ip, port)) } else { ways.other }
    }
}

/// Packets out of the tunnel, one behind the other.
#[derive(Default)]
pub struct In {
    data: Vec<u8>,
    ends: Vec<usize>,
    /// Whether one of them carries more than an acknowledgement.
    pub big: bool,
}

impl In {
    pub fn push(&mut self, packet: &[u8]) {
        self.data.extend_from_slice(packet);
        self.ends.push(self.data.len());
        self.big |= packet.len() > SMALL;
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    fn clear(&mut self) {
        self.data.clear();
        self.ends.clear();
        self.big = false;
    }
}

/// Packets up to this size may be mere acknowledgements.
const SMALL: usize = 100;

pub struct Setup {
    pub exit: Ipv4Addr,
    pub mtu: usize,
    /// The server's own addresses in the tunnel, with their networks.
    pub gateways: Vec<Net>,
    /// Each client has an address of the server's for itself: the one after its own.
    pub pairs: bool,
    /// The addresses at which the name server answers.
    pub name_servers: Vec<IpAddr>,
    /// The addresses at which it answers over TLS.
    pub tls_servers: Vec<IpAddr>,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub congestion: String,
}

struct Flow {
    socket: tokio::net::UdpSocket,
    /// The real addresses the client has sent to, and the ones it knows them by.
    ways: Mutex<HashMap<SocketAddr, (SocketAddr, Open)>>,
    /// The last datagram that went out, for the error that may come back.
    last: Mutex<Option<(SocketAddr, Bytes)>>,
}

pub struct Inner {
    pub rules: Rules,
    pub names: Names,
    facts: Arc<Facts>,
    setup: Setup,
    stack: Stack,
    port: Port,
    clock: Clock,
    listener: Mutex<Option<tokio::task::JoinHandle<()>>>,
    flows: Mutex<HashMap<SocketAddr, Arc<Flow>>>,
    /// Rung for a client whose connections are to end.
    ends: Mutex<HashMap<IpAddr, Arc<Notify>>>,
    /// Takes a packet back to the client it is for.
    back: OnceLock<Box<dyn Fn(&[u8]) + Send + Sync>>,
    dropped_back: AtomicU64,
}

impl Inner {
    pub fn new(setup: Setup, facts: Arc<Facts>) -> Result<Arc<Inner>, String> {
        let clock = Clock::real();
        let stack = Stack::builder(util::random::<32>()).clock(clock.clone()).max_connections(16384).build(clock.now());
        let say = |error: tcpip::Error| format!("the stack: {error}");
        let interface = stack.add_interface(Interface::ip().mtu(setup.mtu).any_address(true)).map_err(say)?;
        for net in &setup.gateways {
            interface.add_address(tcpip::Prefix::new(net.addr, net.len).map_err(|error| error.to_string())?).map_err(say)?;
        }
        for all in ["0.0.0.0/0", "::/0"] {
            stack.add_route(all.parse().expect("a prefix"), Route::through(&interface)).map_err(say)?;
        }
        let port = interface.port(0);
        Ok(Arc::new(Inner {
            rules: Rules::new(),
            names: Names::default(),
            facts,
            setup,
            stack,
            port,
            clock,
            listener: Mutex::new(None),
            flows: Mutex::new(HashMap::new()),
            ends: Mutex::new(HashMap::new()),
            back: OnceLock::new(),
            dropped_back: AtomicU64::new(0),
        }))
    }

    /// Begins to take connections. `back` brings a packet to its client from any thread.
    pub fn start(self: &Arc<Inner>, back: Box<dyn Fn(&[u8]) + Send + Sync>) -> Result<(), String> {
        assert!(self.back.set(back).is_ok(), "started once");
        self.congestion(&self.setup.congestion)?;
        let options = tcpip::UdpOptions { receive_buffer: 8 << 20, send_buffer: 8 << 20, ..Default::default() };
        let socket = self.stack.udp_bind(tcpip::Local::Any, options).map_err(|error| error.to_string())?;
        tokio::spawn(self.clone().datagrams(Arc::new(socket)));
        Ok(())
    }

    /// Connections from now on use this congestion control.
    pub fn congestion(self: &Arc<Inner>, name: &str) -> Result<(), String> {
        let congestion = match name {
            "cubic" => tcpip::tcp::Algorithm::Cubic,
            "reno" => tcpip::tcp::Algorithm::Reno,
            "bbr" => tcpip::tcp::Algorithm::Bbr,
            _ => return Err(format!("{name}: there are cubic, reno and bbr")),
        };
        let connection = tcpip::TcpOptions { nodelay: true, congestion, send_buffer: (64 << 10, 16 << 20), receive_buffer: (256 << 10, 8 << 20), ..Default::default() };
        let options = tcpip::ListenOptions { handshake: tcpip::Handshake::OnAccept, backlog: 4096, connection };
        let mut slot = lock(&self.listener);
        if let Some(old) = slot.take() {
            old.abort();
        }
        // The old listener goes when its task does, which may take a moment.
        let mut listener = self.stack.tcp_listen(tcpip::Local::Any, options.clone());
        for _ in 0..200 {
            if listener.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            listener = self.stack.tcp_listen(tcpip::Local::Any, options.clone());
        }
        let listener = listener.map_err(|error| error.to_string())?;
        let inner = self.clone();
        *slot = Some(tokio::spawn(async move {
            while let Ok(incoming) = listener.accept().await {
                tokio::spawn(inner.clone().connection(incoming));
            }
        }));
        Ok(())
    }

    fn gateway(&self, v4: bool) -> Option<IpAddr> {
        self.setup.gateways.iter().map(|net| net.addr).find(|ip| ip.is_ipv4() == v4)
    }

    fn is_name_server(&self, to: SocketAddr) -> bool {
        to.port() == 53 && self.setup.name_servers.contains(&to.ip())
    }

    fn is_tls_server(&self, to: SocketAddr) -> bool {
        to.port() == 853 && self.setup.tls.is_some() && self.setup.tls_servers.contains(&to.ip())
    }

    /// Takes packets from clients. What this side answers by itself, echoes and errors, goes
    /// to `send` at once, and so does what the stack says to every second packet with data:
    /// given all of them at a time, it would acknowledge them only once. What acknowledgements
    /// set free is left to `output`.
    pub fn take(&self, batch: &mut In, send: &mut dyn FnMut(&[u8])) {
        let mut from = 0;
        let mut given = 0;
        for end in &batch.ends {
            let packet = &batch.data[from..*end];
            from = *end;
            if self.look(packet, send) {
                self.port.input(self.clock.now(), [Received::borrowed(packet)]);
                given += usize::from(packet.len() > SMALL);
                if given == 2 {
                    while self.one(send) {}
                    given = 0;
                }
            }
        }
        while given > 0 && self.one(send) {}
        batch.clear();
    }

    /// Hands some of the packets that wait for clients to `send`; false if none waits.
    fn one(&self, send: &mut dyn FnMut(&[u8])) -> bool {
        let Some(batch) = self.port.take(self.clock.now()) else { return false };
        let mut whole = Vec::new();
        for packet in batch.packets() {
            if packet.body.is_empty() {
                send(packet.head);
            } else {
                whole.clear();
                whole.extend_from_slice(packet.head);
                for piece in packet.body {
                    whole.extend_from_slice(piece);
                }
                send(&whole);
            }
        }
        true
    }

    /// Looks at a packet from a client; says whether the stack is to have it.
    fn look(&self, packet: &[u8], reply: &mut dyn FnMut(&[u8])) -> bool {
        let Some(head) = Head::parse(packet) else { return false };
        if util::is_echo_request(packet, &head) {
            self.facts.pings.fetch_add(1, Ordering::Relaxed);
            let mate = |net: &Net| self.setup.pairs && net.contains(head.dst) && matches!(head.dst, IpAddr::V4(ip) if ip.octets()[3] & 3 == 2);
            let own = self.setup.gateways.iter().any(|net| net.addr == head.dst || mate(net)) || self.setup.name_servers.contains(&head.dst);
            let there = own || matches!(self.rules.decide(SocketAddr::new(head.dst, 0)), Verdict::Real(_));
            if self.rules.echo.load(Ordering::Relaxed)
                && there
                && let Some(pong) = util::echo_reply(packet)
            {
                self.facts.pongs.fetch_add(1, Ordering::Relaxed);
                reply(&pong);
            }
            return false;
        }
        let Some((sport, dport)) = head.ports(packet) else { return true };
        let begins = match head.proto {
            TCP => head.len >= head.at + 20 && packet[head.at + 13] & 0x12 == 2,
            _ => head.proto == UDP,
        };
        let to = SocketAddr::new(head.dst, dport);
        if !begins || self.is_name_server(to) || self.is_tls_server(to) {
            return true;
        }
        let client = SocketAddr::new(head.src, sport);
        let list = if head.proto == TCP { &self.facts.tcp } else { &self.facts.udp };
        match self.rules.decide(to) {
            Verdict::Real(_) => true,
            Verdict::Refuse if head.proto == TCP => true,
            Verdict::Refuse => {
                list.begin(client, to, "refused");
                if let Some(error) = util::icmp_error(head.dst, packet, Why::Port) {
                    reply(&error);
                }
                false
            }
            Verdict::Away(why) => {
                list.begin(client, to, "unreachable");
                if let Some(error) = self.gateway(head.src.is_ipv4()).and_then(|own| util::icmp_error(own, packet, why)) {
                    reply(&error);
                }
                false
            }
            Verdict::Silent => {
                list.begin(client, to, "silent");
                false
            }
        }
    }

    /// Hands some of the packets that wait for clients to `send`, and says how long nothing
    /// more will come by itself. `waker` is woken when something does.
    pub fn output(&self, waker: &Waker, send: &mut dyn FnMut(&[u8])) -> Duration {
        let now = self.clock.now();
        if self.stack.next_timer().is_some_and(|timer| timer <= now) {
            self.stack.advance(now);
        }
        if self.one(send) || self.port.poll_output(&mut Context::from_waker(waker)).is_ready() {
            return Duration::ZERO;
        }
        self.stack.watch_timer(waker);
        match self.stack.next_timer() {
            Some(timer) => timer.since(self.clock.now()),
            None => Duration::from_secs(3600),
        }
    }

    /// The bell for the end of a client's connections.
    fn bell(&self, client: IpAddr) -> Arc<Notify> {
        let mut ends = lock(&self.ends);
        // Bells that nobody waits for are thrown away before they pile up.
        if ends.len() > 4096 {
            ends.retain(|_, bell| Arc::strong_count(bell) > 1);
        }
        ends.entry(client).or_default().clone()
    }

    /// Ends every connection of a client, of all clients without one.
    pub fn cut(&self, client: Option<IpAddr>) {
        for (ip, bell) in lock(&self.ends).iter() {
            if client.is_none_or(|client| client == *ip) {
                bell.notify_waiters();
            }
        }
        lock(&self.flows).retain(|from, _| client.is_some_and(|client| client != from.ip()));
    }

    async fn connection(self: Arc<Inner>, incoming: tcpip::Incoming) {
        let (to, client) = (incoming.local_addr(), incoming.peer_addr());
        let bell = self.bell(client.ip());
        let work = async {
            if self.is_name_server(to) {
                let _open = self.facts.tcp.begin(client, to, "names");
                if let Ok(stream) = incoming.accept().await {
                    let _ = self.names.serve(&self.facts, stream, "tcp", client).await;
                }
                return;
            }
            if self.is_tls_server(to) {
                let open = self.facts.tcp.begin(client, to, "names over tls");
                let config = self.setup.tls.clone().expect("looked at just now");
                if let Ok(stream) = incoming.accept().await {
                    match tokio_rustls::TlsAcceptor::from(config).accept(stream).await {
                        Ok(stream) => {
                            let _ = self.names.serve(&self.facts, stream, "tls", client).await;
                        }
                        Err(_) => open.how("tls failed"),
                    }
                }
                return;
            }
            let Verdict::Real(real) = self.rules.decide(to) else {
                self.facts.tcp.begin(client, to, "refused");
                incoming.reject(Reject::Reset);
                return;
            };
            let open = self.facts.tcp.begin(client, to, "connecting");
            match tokio::time::timeout(Duration::from_secs(15), self.connect(real)).await {
                Ok(Ok(site)) => {
                    open.how("open");
                    match incoming.accept().await {
                        Ok(stream) => relay(stream, site, &open).await,
                        Err(_) => open.how("given up"),
                    }
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    open.how("refused");
                    incoming.reject(Reject::Reset);
                }
                _ => {
                    open.how("silent");
                    incoming.ignore();
                }
            }
        };
        tokio::select! {
            () = work => {}
            () = bell.notified() => {}
        }
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<tokio::net::TcpStream> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(SocketAddrV4::new(self.setup.exit, 0).into())?;
        win::refuse_quickly(&socket);
        let stream = socket.connect(to).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    async fn datagrams(self: Arc<Inner>, socket: Arc<tcpip::UdpSocket>) {
        let mut waiting = Vec::new();
        while socket.recv_many(&mut waiting, 256).await.is_ok() {
            for datagram in waiting.drain(..) {
                if self.is_name_server(datagram.dst) {
                    let (inner, socket) = (self.clone(), socket.clone());
                    tokio::spawn(async move {
                        if let Some(answer) = inner.names.answer(&inner.facts, &datagram.payload, "udp", datagram.src).await {
                            let _ = socket.try_send(&[datagram.reply(Bytes::from(answer))]);
                        }
                    });
                } else if let Verdict::Real(real) = self.rules.decide(datagram.dst) {
                    self.outbound(&socket, datagram, real);
                }
            }
        }
    }

    fn outbound(self: &Arc<Inner>, socket: &Arc<tcpip::UdpSocket>, datagram: Datagram, real: SocketAddr) {
        let client = datagram.src;
        let mut flows = lock(&self.flows);
        let flow = match flows.get(&client) {
            Some(flow) => flow.clone(),
            None => {
                if flows.len() >= FLOWS {
                    return;
                }
                let Ok(own) = self.udp_exit() else { return };
                let flow = Arc::new(Flow { socket: own, ways: Mutex::new(HashMap::new()), last: Mutex::new(None) });
                flows.insert(client, flow.clone());
                tokio::spawn(self.clone().inbound(flow.clone(), socket.clone(), client));
                flow
            }
        };
        drop(flows);
        {
            let mut ways = lock(&flow.ways);
            if ways.len() >= 1024 && !ways.contains_key(&real) {
                return;
            }
            let (_, open) = ways.entry(real).or_insert_with(|| (datagram.dst, self.facts.udp.begin(client, datagram.dst, "open")));
            open.up.fetch_add(datagram.payload.len() as u64, Ordering::Relaxed);
        }
        *lock(&flow.last) = Some((datagram.dst, datagram.payload.slice(..datagram.payload.len().min(512))));
        // Tokio would refuse the first datagram until it has seen that the socket takes some.
        let _ = socket2::SockRef::from(&flow.socket).send_to(&datagram.payload, &real.into());
    }

    fn udp_exit(&self) -> io::Result<tokio::net::UdpSocket> {
        let socket = std::net::UdpSocket::bind(SocketAddrV4::new(self.setup.exit, 0))?;
        let both = socket2::SockRef::from(&socket);
        both.set_recv_buffer_size(4 << 20)?;
        both.set_send_buffer_size(1 << 20)?;
        socket.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(socket)
    }

    /// Brings what comes back for a flow to its client, until the flow has been idle.
    async fn inbound(self: Arc<Inner>, flow: Arc<Flow>, socket: Arc<tcpip::UdpSocket>, client: SocketAddr) {
        let bell = self.bell(client.ip());
        let mut buffer = vec![0u8; 65536];
        loop {
            let got = tokio::select! {
                got = tokio::time::timeout(FLOW_IDLE, flow.socket.recv_from(&mut buffer)) => got,
                () = bell.notified() => break,
            };
            match got {
                Ok(Ok((len, from))) => {
                    let ways = lock(&flow.ways);
                    // Only those the client has spoken to may answer.
                    if let Some((known, open)) = ways.get(&from) {
                        open.down.fetch_add(len as u64, Ordering::Relaxed);
                        let _ = socket.try_send(&[Datagram::new(*known, client, Bytes::copy_from_slice(&buffer[..len]))]);
                    }
                }
                Ok(Err(_)) => {
                    // Windows says that a port was closed, and not which: the last one, as a rule.
                    let last = lock(&flow.last).take();
                    if let Some((to, payload)) = last {
                        for (known, open) in lock(&flow.ways).values() {
                            if *known == to {
                                open.how("refused");
                            }
                        }
                        let quote = util::udp_quote(client, to, &payload);
                        if let (Some(error), Some(back)) = (util::icmp_error(to.ip(), &quote, Why::Port), self.back.get()) {
                            back(&error);
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let mut flows = lock(&self.flows);
        if flows.get(&client).is_some_and(|current| Arc::ptr_eq(current, &flow)) {
            flows.remove(&client);
        }
    }

    pub fn facts(&self) -> Value {
        let tcp = self.stack.stats().tcp();
        json!({
            "connections": self.stack.connection_count(),
            "memory": self.stack.memory_used(),
            "segments_sent": tcp.segments_sent,
            "segments_sent_again": tcp.segments_sent_again,
            "dropped": self.dropped_back.load(Ordering::Relaxed),
        })
    }
}

/// Carries bytes both ways until both are done. A reset on one side is one on the other.
async fn relay(stream: tcpip::TcpStream, mut site: tokio::net::TcpStream, open: &Conn) {
    let clean = {
        let (read, mut write) = site.split();
        let up = async {
            let mut pieces: Vec<Bytes> = Vec::new();
            loop {
                match stream.recv().await {
                    Ok(Some(piece)) => pieces.push(piece),
                    Ok(None) => {
                        let _ = write.shutdown().await;
                        return true;
                    }
                    Err(_) => return false,
                }
                // Whatever else is there goes along.
                let mut total = pieces[0].len();
                while total < 256 << 10
                    && pieces.len() < 256
                    && let Ok(Some(piece)) = stream.try_recv()
                {
                    total += piece.len();
                    pieces.push(piece);
                }
                open.up.fetch_add(total as u64, Ordering::Relaxed);
                let mut slices: Vec<io::IoSlice> = pieces.iter().map(|piece| io::IoSlice::new(piece)).collect();
                let mut left = &mut slices[..];
                while !left.is_empty() {
                    match write.write_vectored(left).await {
                        Ok(0) | Err(_) => return false,
                        Ok(sent) => io::IoSlice::advance_slices(&mut left, sent),
                    }
                }
                pieces.clear();
            }
        };
        let down = async {
            loop {
                if read.readable().await.is_err() {
                    return false;
                }
                let got = SCRATCH.with_borrow_mut(|scratch| read.try_read(scratch).map(|len| Bytes::copy_from_slice(&scratch[..len])));
                match got {
                    Ok(bytes) if bytes.is_empty() => {
                        let _ = stream.try_shutdown();
                        return true;
                    }
                    Ok(bytes) => {
                        open.down.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                        if stream.send(bytes).await.is_err() {
                            return false;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return false,
                }
            }
        };
        tokio::pin!(up, down);
        // One side may be done long before the other; one that fails ends both.
        tokio::select! {
            done = &mut up => done && down.await,
            done = &mut down => done && up.await,
        }
    };
    if clean {
        open.how("done");
    } else {
        open.how("reset");
        stream.abort();
        let _ = socket2::SockRef::from(&site).set_linger(Some(Duration::ZERO));
    }
}

thread_local! {
    static SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 256 << 10]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_go_where_they_are_told() {
        let rules = Rules::new();
        let decide = |to: &str| rules.decide(to.parse().unwrap());
        let real = |to: &str| Verdict::Real(to.parse().unwrap());
        assert_eq!(decide("127.77.1.5:80"), real("127.77.1.5:80"));
        assert_eq!(decide("[fd77::7f4d:105]:80"), real("127.77.1.5:80"));
        assert_eq!(decide("127.0.0.1:11434"), Verdict::Away(Why::Host), "nothing of this PC but the test net");
        assert_eq!(decide("8.8.8.8:53"), Verdict::Away(Why::Host));
        rules.map("1.1.1.1:853", "127.77.9.9:4443").unwrap();
        rules.map("9.9.9.9", "127.77.9.8").unwrap();
        assert_eq!(decide("1.1.1.1:853"), real("127.77.9.9:4443"));
        assert_eq!(decide("1.1.1.1:443"), Verdict::Away(Why::Host));
        assert_eq!(decide("9.9.9.9:443"), real("127.77.9.8:443"));
        rules.say("127.77.3.0/24", "silent").unwrap();
        rules.say("127.77.3.1:80", "refuse").unwrap();
        rules.say("127.77.3.2", "real").unwrap();
        assert_eq!(decide("127.77.3.1:80"), Verdict::Refuse);
        assert_eq!(decide("127.77.3.1:81"), Verdict::Silent);
        assert_eq!(decide("127.77.3.2:81"), real("127.77.3.2:81"));
        rules.others("silent").unwrap();
        assert_eq!(decide("8.8.8.8:53"), Verdict::Silent);
        assert!(rules.allow("192.168.1.0/24").is_err());
        assert!(rules.allow("0.0.0.0/0").is_err());
        assert!(rules.map("10.1.1.1", "192.168.1.1").is_ok());
        assert_eq!(decide("10.1.1.1:80"), Verdict::Silent, "a map leads nowhere outside either");
        rules.forget();
        assert_eq!(decide("127.77.3.1:80"), real("127.77.3.1:80"));
    }
}
