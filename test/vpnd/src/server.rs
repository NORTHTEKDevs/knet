// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! One server: its sockets outside, the network inside, and the VPN protocol between them.

use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::Waker;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::unbounded_channel;

use crate::facts::Facts;
use crate::inner::{In, Inner};
use crate::outer::{Out, Stream, Via};
use crate::trouble::{Link, Trouble};
use crate::util::lock;
use crate::win::{self, Alarm};

/// A VPN protocol: it turns packets outside into packets inside and back.
pub trait Vpn: Send + Sync {
    /// A packet has come from outside. What was in it goes to `batch`, answers go to `out`.
    fn outer(&self, via: &Via, packet: &[u8], batch: &mut In, out: &mut Out);
    /// An IP packet for one of the clients.
    fn inner(&self, packet: &[u8], out: &mut Out);
    /// Called every 50 ms.
    fn tick(&self, out: &mut Out);
    /// A connection of a client over TCP has ended.
    fn gone(&self, _via: &Via) {}
    /// Whether nobody new is let in, not even to a connection over TCP.
    fn refuses(&self) -> bool {
        false
    }
    /// A command that only this protocol knows; none if it does not know it either.
    fn command(&self, what: &str, args: &Value, out: &mut Out) -> Option<Result<Value, String>>;
    fn facts(&self) -> Value;
}

pub struct Server {
    pub kind: &'static str,
    pub facts: Arc<Facts>,
    pub inner: Arc<Inner>,
    pub up: Arc<Link>,
    pub down: Arc<Link>,
    pub vpn: Arc<dyn Vpn>,
    /// Held while packets are taken from the network inside and sent, so that they leave in
    /// the order they were made in; and how many threads wait to bring packets to it.
    turn: Mutex<()>,
    waiting: AtomicUsize,
}

const TICK: Duration = Duration::from_millis(50);

/// Datagrams as they came, one behind the other.
#[derive(Default)]
struct Pile {
    data: Vec<u8>,
    /// Who sent each, and where it ends.
    ends: Vec<(SocketAddr, usize)>,
}

impl Pile {
    const LARGEST: usize = 65536;

    /// Takes what waits at the socket, but not more than is good to work on at a time.
    fn fill(&mut self, socket: &UdpSocket) {
        self.data.resize(4 * Pile::LARGEST, 0);
        self.ends.clear();
        let mut at = 0;
        while self.ends.len() < 64 && at + Pile::LARGEST <= self.data.len() {
            let Ok((len, peer)) = socket.recv_from(&mut self.data[at..at + Pile::LARGEST]) else { break };
            at += len;
            self.ends.push((peer, at));
        }
    }
}

/// The way from the thread that reads a socket to the one that works on what it read.
#[derive(Default)]
struct Lane {
    state: Mutex<LaneState>,
    changed: Condvar,
}

#[derive(Default)]
struct LaneState {
    full: VecDeque<Pile>,
    empty: Vec<Pile>,
    busy: bool,
}

impl Lane {
    /// Whether nothing waits and nothing is being worked on.
    fn idle(&self) -> bool {
        let state = lock(&self.state);
        !state.busy && state.full.is_empty()
    }

    /// Hands a pile over and gives an empty one back; waits while many are waiting.
    fn give(&self, pile: Pile) -> Pile {
        let mut state = lock(&self.state);
        while state.full.len() >= 16 {
            state = self.changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        state.full.push_back(pile);
        self.changed.notify_all();
        state.empty.pop().unwrap_or_default()
    }

    fn next(&self) -> Pile {
        let mut state = lock(&self.state);
        loop {
            if let Some(pile) = state.full.pop_front() {
                state.busy = true;
                return pile;
            }
            state = self.changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn done(&self, pile: Pile) {
        let mut state = lock(&self.state);
        state.busy = false;
        state.empty.push(pile);
        self.changed.notify_all();
    }
}

impl Server {
    pub fn start(kind: &'static str, facts: Arc<Facts>, inner: Arc<Inner>, vpn: Arc<dyn Vpn>) -> Result<Arc<Server>, String> {
        let server = Arc::new(Server { kind, facts, inner, up: Link::new("up"), down: Link::new("down"), vpn, turn: Mutex::new(()), waiting: AtomicUsize::new(0) });
        let me = server.clone();
        server.up.start(Box::new(move |packets| {
            let mut out = Out::new(&me.down);
            let mut batch = In::default();
            for (via, packet) in packets {
                me.vpn.outer(&via, &packet, &mut batch, &mut out);
            }
            me.inside(&mut batch, &mut out);
        }));
        let me = server.clone();
        server.down.start(Box::new(move |packets| Out::new(&me.down).late(packets)));
        let me = server.clone();
        server.inner.start(Box::new(move |packet| {
            let mut out = Out::new(&me.down);
            me.vpn.inner(packet, &mut out);
        }))?;
        let me = server.clone();
        std::thread::Builder::new().name("pump".into()).spawn(move || me.pump()).map_err(|error| error.to_string())?;
        Ok(server)
    }

    /// Hands the packets that came out of the tunnel to the network inside.
    fn inside(&self, batch: &mut In, out: &mut Out) {
        if batch.big {
            self.waiting.fetch_add(1, Ordering::Relaxed);
            let _turn = lock(&self.turn);
            self.waiting.fetch_sub(1, Ordering::Relaxed);
            self.inner.take(batch, &mut |packet| self.vpn.inner(packet, out));
            out.flush();
        } else if !batch.is_empty() {
            self.inner.take(batch, &mut |packet| self.vpn.inner(packet, out));
        }
        out.flush();
    }

    /// A packet has come in from a client, over any socket.
    pub fn received(&self, via: &Via, packet: &[u8], batch: &mut In, out: &mut Out) {
        if self.up.pass(via, packet) {
            self.vpn.outer(via, packet, batch, out);
        }
    }

    /// Reads from a UDP socket for as long as the program runs. When much comes in, a second
    /// thread does the work while the first reads on; a few packets are not worth the way.
    pub fn listen(self: &Arc<Server>, socket: UdpSocket) -> Result<(), String> {
        let local = socket.local_addr().map_err(|error| error.to_string())?;
        let socket = Arc::new(socket);
        let lane = Arc::new(Lane::default());
        let (server, from, way) = (self.clone(), lane.clone(), socket.clone());
        let work = move || {
            let mut batch = In::default();
            loop {
                let pile = from.next();
                server.pile(&way, local, &pile, &mut batch);
                from.done(pile);
            }
        };
        std::thread::Builder::new().name("work".into()).spawn(work).map_err(|error| error.to_string())?;
        let server = self.clone();
        let read = move || {
            let mut batch = In::default();
            let mut pile = Pile::default();
            loop {
                win::wait_readable(&socket, 1000);
                pile.fill(&socket);
                if pile.ends.is_empty() {
                    continue;
                }
                if pile.ends.len() <= 4 && lane.idle() {
                    server.pile(&socket, local, &pile, &mut batch);
                } else {
                    pile = lane.give(pile);
                }
            }
        };
        std::thread::Builder::new().name("receive".into()).spawn(read).map_err(|error| error.to_string())?;
        Ok(())
    }

    fn pile(&self, socket: &Arc<UdpSocket>, local: SocketAddr, pile: &Pile, batch: &mut In) {
        let mut out = Out::new(&self.down);
        let mut from = 0;
        for (peer, end) in &pile.ends {
            let via = Via::Udp { socket: socket.clone(), peer: *peer, local };
            self.received(&via, &pile.data[from..*end], batch, &mut out);
            from = *end;
        }
        self.inside(batch, &mut out);
    }

    /// Takes clients over TCP for as long as the program runs.
    pub fn listen_stream(self: &Arc<Server>, listener: std::net::TcpListener) -> Result<(), String> {
        let say = |error: std::io::Error| error.to_string();
        listener.set_nonblocking(true).map_err(say)?;
        let local = listener.local_addr().map_err(say)?;
        let listener = TcpListener::from_std(listener).map_err(say)?;
        let server = self.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(_) if server.vpn.refuses() => {
                        server.facts.refused.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok((socket, peer)) => {
                        tokio::spawn(server.clone().stream(socket, peer, local));
                    }
                    Err(_) => tokio::time::sleep(TICK).await,
                }
            }
        });
        Ok(())
    }

    /// Serves one client over TCP: before each packet stands its length.
    async fn stream(self: Arc<Server>, socket: TcpStream, peer: SocketAddr, local: SocketAddr) {
        let _ = socket.set_nodelay(true);
        let (mut read, mut write) = socket.into_split();
        let (queue, mut lines) = unbounded_channel::<Vec<u8>>();
        let waiting = Arc::new(AtomicUsize::new(0));
        let stream = Arc::new(Stream::new(peer, local, queue, waiting.clone()));
        let via = Via::Tcp(stream.clone());
        let mut writer = tokio::spawn(async move {
            while let Some(mut data) = lines.recv().await {
                // An empty piece is the last one.
                let mut last = data.is_empty();
                while !last && data.len() < 1 << 16 {
                    let Ok(more) = lines.try_recv() else { break };
                    last = more.is_empty();
                    data.extend_from_slice(&more);
                }
                if write.write_all(&data).await.is_err() {
                    break;
                }
                waiting.fetch_sub(data.len(), Ordering::Relaxed);
                if last {
                    break;
                }
            }
        });
        let mut data = vec![0u8; 1 << 18];
        let mut have = 0;
        loop {
            while self.up.full() && !writer.is_finished() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let got = tokio::select! {
                got = read.read(&mut data[have..]) => got.unwrap_or(0),
                _ = &mut writer => 0,
            };
            if got == 0 {
                break;
            }
            have += got;
            let mut out = Out::new(&self.down);
            let mut batch = In::default();
            let mut at = 0;
            while let Some((size, rest)) = data[at..have].split_first_chunk::<2>()
                && let Some(packet) = rest.get(..usize::from(u16::from_be_bytes(*size)))
            {
                self.received(&via, packet, &mut batch, &mut out);
                at += 2 + packet.len();
            }
            self.inside(&mut batch, &mut out);
            data.copy_within(at..have, 0);
            have -= at;
        }
        self.vpn.gone(&via);
        stream.close();
        if !writer.is_finished() {
            let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
        }
    }

    /// Sends what the network inside has for clients, and keeps the protocol's time.
    fn pump(&self) {
        let alarm = Alarm::new();
        let waker = Waker::from(alarm.clone());
        let mut tick = Instant::now();
        loop {
            // Whoever brings packets goes first: acknowledgements must not wait for data.
            for _ in 0..1000 {
                if self.waiting.load(Ordering::Relaxed) == 0 {
                    break;
                }
                std::thread::yield_now();
            }
            let mut out = Out::new(&self.down);
            let idle = {
                let _turn = lock(&self.turn);
                let idle = self.inner.output(&waker, &mut |packet| self.vpn.inner(packet, &mut out));
                out.flush();
                idle
            };
            let now = Instant::now();
            if now >= tick {
                self.vpn.tick(&mut out);
                out.flush();
                tick = now + TICK;
            }
            if !idle.is_zero() {
                alarm.wait(idle.min(tick.saturating_duration_since(Instant::now())));
            }
        }
    }

    fn links(&self, args: &Value) -> Result<Vec<&Arc<Link>>, String> {
        match args["dir"].as_str().unwrap_or("both") {
            "up" => Ok(vec![&self.up]),
            "down" => Ok(vec![&self.down]),
            "both" => Ok(vec![&self.up, &self.down]),
            other => Err(format!("{other}: a direction is up (from the client), down (to the client) or both")),
        }
    }

    /// Does what a line of the control says.
    pub fn command(&self, args: &Value) -> Result<Value, String> {
        let text = |name: &str| args[name].as_str().ok_or(format!("{name} is missing"));
        match text("do")? {
            "trouble" => {
                let add = args["add"].as_bool().unwrap_or(false);
                for link in self.links(args)? {
                    let before = if add { link.trouble() } else { Trouble::default() };
                    link.set(before.with(args)?);
                }
            }
            "calm" => {
                for link in self.links(args)? {
                    link.set(Trouble::default());
                }
            }
            "facts" => {
                let mut facts = self.facts.json(args["most"].as_u64().unwrap_or(1000) as usize);
                let map = facts.as_object_mut().expect("an object");
                map.insert("kind".into(), json!(self.kind));
                map.insert("up".into(), self.up.facts());
                map.insert("down".into(), self.down.facts());
                map.insert("stack".into(), self.inner.facts());
                if let Value::Object(more) = self.vpn.facts() {
                    map.extend(more);
                }
                return Ok(facts);
            }
            "clear" => self.facts.clear(),
            "names" => self.inner.names.set(&args["names"])?,
            "map" => self.inner.rules.map(text("from")?, args["to"].as_str().unwrap_or(""))?,
            "way" => match args["to"].as_str() {
                Some("others") => self.inner.rules.others(text("is")?)?,
                Some(to) => self.inner.rules.say(to, text("is")?)?,
                None => self.inner.rules.forget(),
            },
            "echo" => self.inner.rules.echo.store(args["on"].as_bool().ok_or("on is missing")?, Ordering::Relaxed),
            "congestion" => self.inner.congestion(text("name")?)?,
            "cut" => self.inner.cut(None),
            what => {
                let mut out = Out::new(&self.down);
                return self.vpn.command(what, args, &mut out).unwrap_or_else(|| Err(format!("{what}: no such command")));
            }
        }
        Ok(json!({}))
    }
}
