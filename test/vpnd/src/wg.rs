// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
//! WireGuard, by BoringTun.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};

use crate::facts::Facts;
use crate::inner::{In, Inner};
use crate::outer::{Out, Via};
use crate::server::Vpn;
use crate::util::{Head, b64, lock, random, seconds, with_buffer};

pub struct PeerSetup {
    /// Who the peer is; its private key is known if this program made it up.
    pub public: [u8; 32],
    pub private: Option<[u8; 32]>,
    pub psk: Option<[u8; 32]>,
    pub v4: IpAddr,
    pub v6: Option<IpAddr>,
}

struct Session {
    tunn: Tunn,
    /// The number that the indices of this peer's sessions begin with.
    index: u32,
    via: Option<Via>,
    /// Set once a packet with data has come in with the present keys.
    up: bool,
    since: f64,
    last_in: f64,
}

struct Peer {
    setup: PeerSetup,
    session: Mutex<Session>,
    handshakes: AtomicU64,
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
}

pub struct Wg {
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    keepalive: Option<u16>,
    peers: Vec<Peer>,
    by_key: HashMap<[u8; 32], usize>,
    by_ip: HashMap<IpAddr, usize>,
    by_index: Mutex<HashMap<u32, usize>>,
    facts: Arc<Facts>,
    inner: Arc<Inner>,
    /// Nobody gets a new session.
    refuse: AtomicBool,
    /// Handshakes are answered, and nothing after them.
    first_only: AtomicBool,
}

impl Wg {
    pub fn new(secret: [u8; 32], peers: Vec<PeerSetup>, keepalive: Option<u16>, cookies: bool, facts: Arc<Facts>, inner: Arc<Inner>) -> Arc<Wg> {
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret);
        // With a limit of none every handshake has to bring a cookie, as if under load.
        let limiter = Arc::new(RateLimiter::new(&public, if cookies { 0 } else { 100_000 }));
        let by_key = peers.iter().enumerate().map(|(at, peer)| (peer.public, at)).collect();
        let mut by_ip = HashMap::new();
        for (at, peer) in peers.iter().enumerate() {
            by_ip.insert(peer.v4, at);
            by_ip.extend(peer.v6.map(|v6| (v6, at)));
        }
        let mut wg = Wg {
            secret,
            public,
            limiter,
            keepalive,
            peers: Vec::new(),
            by_key,
            by_ip,
            by_index: Mutex::new(HashMap::new()),
            facts,
            inner,
            refuse: AtomicBool::new(false),
            first_only: AtomicBool::new(false),
        };
        for (at, setup) in peers.into_iter().enumerate() {
            let session = Mutex::new(wg.fresh(&setup, at));
            let zero = || AtomicU64::new(0);
            wg.peers.push(Peer { setup, session, handshakes: zero(), packets_in: zero(), bytes_in: zero(), packets_out: zero(), bytes_out: zero() });
        }
        Arc::new(wg)
    }

    pub fn public(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// A peer that this server has never spoken to.
    fn fresh(&self, setup: &PeerSetup, at: usize) -> Session {
        let mut indices = lock(&self.by_index);
        let index = loop {
            // BoringTun counts the sessions of a peer in the lower eight bits.
            let index = u32::from_le_bytes(random()) >> 8;
            if !indices.contains_key(&index) {
                break index;
            }
        };
        indices.retain(|_, peer| *peer != at);
        indices.insert(index, at);
        let tunn = Tunn::new(self.secret.clone(), PublicKey::from(setup.public), setup.psk, self.keepalive, index, Some(self.limiter.clone()));
        Session { tunn, index, via: None, up: false, since: 0.0, last_in: 0.0 }
    }

    fn forget(&self, at: usize) {
        *lock(&self.peers[at].session) = self.fresh(&self.peers[at].setup, at);
        self.inner.cut(Some(self.peers[at].setup.v4));
        if let Some(v6) = self.peers[at].setup.v6 {
            self.inner.cut(Some(v6));
        }
    }

    /// Whom a packet belongs to, and whether it begins a session.
    fn whose(&self, packet: &Packet) -> Option<(usize, bool)> {
        let index = match packet {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.secret, &self.public, init).ok()?;
                return self.by_key.get(&half.peer_static_public).map(|at| (*at, true));
            }
            Packet::HandshakeResponse(packet) => packet.receiver_idx,
            Packet::PacketCookieReply(packet) => packet.receiver_idx,
            Packet::PacketData(packet) => packet.receiver_idx,
        };
        lock(&self.by_index).get(&(index >> 8)).map(|at| (*at, false))
    }

    fn chosen(&self, args: &Value) -> Result<Vec<usize>, String> {
        match args["client"].as_u64() {
            None => Ok((0..self.peers.len()).collect()),
            Some(number) if (1..=self.peers.len() as u64).contains(&number) => Ok(vec![number as usize - 1]),
            Some(number) => Err(format!("there is no client {number}")),
        }
    }
}

impl Wg {
    fn open(&self, via: &Via, packet: &[u8], buffer: &mut [u8], batch: &mut In, out: &mut Out) {
        let bad = || {
            self.facts.bad_packets.fetch_add(1, Ordering::Relaxed);
        };
        let Ok(parsed) = Tunn::parse_incoming_packet(packet) else { return bad() };
        let Some((at, begins)) = self.whose(&parsed) else { return bad() };
        if begins && self.refuse.load(Ordering::Relaxed) {
            self.facts.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if !begins && self.first_only.load(Ordering::Relaxed) {
            return;
        }
        let peer = &self.peers[at];
        let mut session = lock(&peer.session);
        let session = &mut *session;
        let mut input = packet;
        loop {
            match session.tunn.decapsulate(Some(via.peer().ip()), input, buffer) {
                TunnResult::WriteToNetwork(answer) => {
                    // A response to a handshake is the word that the client gets new keys.
                    if begins && answer[0] == 2 {
                        peer.handshakes.fetch_add(1, Ordering::Relaxed);
                        self.facts.handshakes.fetch_add(1, Ordering::Relaxed);
                        if session.up {
                            self.facts.renegotiations.fetch_add(1, Ordering::Relaxed);
                        }
                        self.facts.event("handshake", json!({"client": at + 1, "from": via.to_string()}));
                    }
                    if answer[0] != 3 {
                        session.via = Some(via.clone());
                    }
                    out.send(via, answer);
                    input = &[];
                    continue;
                }
                TunnResult::WriteToTunnelV4(inner, _) | TunnResult::WriteToTunnelV6(inner, _) => {
                    session.via = Some(via.clone());
                    peer.packets_in.fetch_add(1, Ordering::Relaxed);
                    peer.bytes_in.fetch_add(inner.len() as u64, Ordering::Relaxed);
                    session.last_in = seconds();
                    if !session.up {
                        session.up = true;
                        session.since = session.last_in;
                        self.facts.event("up", json!({"client": at + 1, "address": peer.setup.v4.to_string()}));
                    }
                    match Head::parse(inner) {
                        Some(head) if head.src == peer.setup.v4 || Some(head.src) == peer.setup.v6 => batch.push(inner),
                        _ => {
                            self.facts.bad_source.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                TunnResult::Done => {
                    if !input.is_empty() {
                        session.via = Some(via.clone());
                        session.last_in = seconds();
                    }
                }
                TunnResult::Err(_) => bad(),
            }
            break;
        }
    }
}

impl Vpn for Wg {
    fn outer(&self, via: &Via, packet: &[u8], batch: &mut In, out: &mut Out) {
        with_buffer(|buffer| self.open(via, packet, buffer, batch, out));
    }

    fn inner(&self, packet: &[u8], out: &mut Out) {
        let Some(head) = Head::parse(packet) else { return };
        let Some(peer) = self.by_ip.get(&head.dst).map(|at| &self.peers[*at]) else { return };
        let mut session = lock(&peer.session);
        let session = &mut *session;
        // Without an address there is nobody to send to, not even a handshake.
        let Some(via) = session.via.clone() else { return };
        if self.first_only.load(Ordering::Relaxed) {
            return;
        }
        with_buffer(|buffer| {
            if let TunnResult::WriteToNetwork(sealed) = session.tunn.encapsulate(packet, buffer) {
                peer.packets_out.fetch_add(1, Ordering::Relaxed);
                peer.bytes_out.fetch_add(packet.len() as u64, Ordering::Relaxed);
                out.send(&via, sealed);
            }
        });
    }

    fn tick(&self, out: &mut Out) {
        self.limiter.reset_count();
        for (at, peer) in self.peers.iter().enumerate() {
            let mut guard = lock(&peer.session);
            let session = &mut *guard;
            let mut buffer = [0u8; 2048];
            match session.tunn.update_timers(&mut buffer) {
                TunnResult::WriteToNetwork(packet) => {
                    if let Some(via) = session.via.clone()
                        && !self.first_only.load(Ordering::Relaxed)
                    {
                        out.send(&via, packet);
                    }
                }
                TunnResult::Err(_) => {
                    // The keys are too old: from here on the peer is one never spoken to.
                    let was_up = session.up;
                    drop(guard);
                    if was_up {
                        self.facts.event("expired", json!({"client": at + 1}));
                    }
                    *lock(&peer.session) = self.fresh(&peer.setup, at);
                }
                _ => {}
            }
        }
    }

    fn command(&self, what: &str, args: &Value, out: &mut Out) -> Option<Result<Value, String>> {
        let on = args["on"].as_bool().unwrap_or(true);
        Some((|| {
            match what {
                "refuse" => self.refuse.store(on, Ordering::Relaxed),
                "first_only" => self.first_only.store(on, Ordering::Relaxed),
                "forget" => {
                    for at in self.chosen(args)? {
                        self.forget(at);
                    }
                    self.facts.event("forgotten", json!({}));
                }
                "renegotiate" => {
                    let mut asked = 0;
                    for at in self.chosen(args)? {
                        let mut session = lock(&self.peers[at].session);
                        let session = &mut *session;
                        let mut buffer = [0u8; 2048];
                        if let Some(via) = session.via.clone()
                            && let TunnResult::WriteToNetwork(packet) = session.tunn.format_handshake_initiation(&mut buffer, true)
                        {
                            out.send(&via, packet);
                            asked += 1;
                        }
                    }
                    return Ok(json!({"asked": asked}));
                }
                _ => return Err(format!("{what}: no such command for WireGuard")),
            }
            Ok(json!({}))
        })())
    }

    fn facts(&self) -> Value {
        let clients: Vec<Value> = self
            .peers
            .iter()
            .enumerate()
            .map(|(at, peer)| {
                let session = lock(&peer.session);
                let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
                json!({
                    "client": at + 1,
                    "public": b64(&peer.setup.public),
                    "address": peer.setup.v4.to_string(),
                    "from": session.via.as_ref().map(|via| via.to_string()),
                    "up": session.up,
                    "since": session.since,
                    "last_in": session.last_in,
                    "index": session.index,
                    "handshakes": get(&peer.handshakes),
                    "packets_in": get(&peer.packets_in),
                    "bytes_in": get(&peer.bytes_in),
                    "packets_out": get(&peer.packets_out),
                    "bytes_out": get(&peer.bytes_out),
                })
            })
            .collect();
        json!({"clients": clients})
    }
}
