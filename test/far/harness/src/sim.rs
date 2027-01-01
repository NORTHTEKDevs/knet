// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The two ends and the network between them.
use crate::app::{Caller, End, Script};
use crate::far::{v4, v6, Addr, Far};
use crate::net::*;
use crate::rt::mem;
use crate::smol::Smol;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

pub const PORT: u16 = 1000; // the server's port for script i is PORT + i

#[derive(Clone, Debug)]
pub struct Plan {
    pub seed: u64,
    pub smol: bool,
    pub six: bool,
    pub mtu: usize,
    pub mtu_b: usize,
    pub up: Way,
    pub down: Way,
    pub lag: u64,
    pub scripts: Vec<Script>,
    pub buffers: usize, // of smoltcp
    pub ack_delay: Option<u64>,
    pub break_from: u64, // the way is broken in both directions for a while
    pub break_for: u64,
    pub plain: u8, // a box on the way takes options out of the SYNs: 1 SACK, 2 window scale, 4 segment size
    pub blind: f64, // packets per step from one who knows addresses and ports, but no numbers
    pub limit: u64, // us of virtual time
}

pub enum Peer { Far(Box<Caller>, HashMap<(u16, u16), u16>, HashMap<u16, u16>), Smol(Box<Smol>) }

pub struct World {
    pub t: u64,
    pub plan: Plan,
    rng: Rng,
    seq: u64,
    events: BinaryHeap<Reverse<(u64, u64, bool)>>,
    packets: HashMap<u64, Vec<u8>>,
    pub up: Link,
    pub down: Link,
    pub a: Caller,
    pub b: Peer,
    pub trace: Trace,
    opened: usize,
    pub base_mem: i64,
    pub steps: u64,
    pub sent_again: u64,
    pub sacks: u64,
    spill: Vec<Vec<u8>>,
    called: HashMap<u16, u16>, // from which port of the client the server was called last
    pub moves: u64,
}

pub fn client(six: bool) -> Addr { if six { v6(2) } else { v4(10, 7, 0, 2) } }
pub fn server(six: bool) -> Addr { if six { v6(80) } else { v4(93, 184, 216, 34) } }

// What many user mode NATs do: no option but the ones they know.
fn plainer(p: &mut [u8], how: u8) {
    let Some(g) = tcp(p) else { return };
    if how == 0 || g.flags & SYN == 0 { return }
    let h = ends(p).unwrap().0;
    let mut i = h + 20;
    while i + 1 < g.data_at {
        let k = p[i];
        if k == 0 { break }
        if k == 1 { i += 1; continue }
        let n = p[i + 1] as usize;
        if n < 2 { break }
        if (k == 4 && how & 1 != 0) || (k == 3 && how & 2 != 0) || (k == 2 && how & 4 != 0) { p[i..i + n].fill(1) }
        i += n;
    }
    seal(p, 16);
}

fn set16(p: &mut [u8], at: usize, v: u16, sum_at: usize) {
    // the checksum changes with it, so that a damaged packet stays damaged
    let old = u16be(p, at);
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
    let mut x = !u16be(p, sum_at) as u32 + !old as u32 + v as u32;
    while x >> 16 != 0 { x = (x & 65535) + (x >> 16) }
    let c = !(x as u16);
    p[sum_at..sum_at + 2].copy_from_slice(&c.to_be_bytes());
}

impl World {
    pub fn new(plan: Plan, trace: bool) -> World {
        let mut rng = Rng(plan.seed ^ 0x5eed);
        mem().reset(plan.seed.wrapping_mul(0x9E3779B97F4A7C15));
        let base = 1_000_000 + rng.below(1 << 40) as i64;
        let a = Caller::new(Far::new(Some(client(false)), Some(client(true)), plan.mtu), base, plan.lag);
        let b = if plan.smol {
            let mut s = Smol::new(server(false), server(true), plan.mtu_b, plan.seed);
            for (i, x) in plan.scripts.iter().enumerate() { s.listen(PORT + i as u16, x.clone(), plan.buffers, plan.buffers, plan.ack_delay) }
            Peer::Smol(Box::new(s))
        } else {
            Peer::Far(Box::new(Caller::new(Far::new(Some(server(false)), Some(server(true)), plan.mtu_b), base + 12345, plan.lag)), HashMap::new(), HashMap::new())
        };
        let base_mem = a.f.count(2);
        let mut w = World { t: 0, rng, seq: 0, events: BinaryHeap::new(), packets: HashMap::new(), up: Link::new(plan.up.clone()), down: Link::new(plan.down.clone()), a, b, trace: Trace::default(), opened: 0, base_mem, steps: 0, sent_again: 0, sacks: 0, spill: vec![], called: HashMap::new(), moves: 0, plan };
        w.trace.on = trace;
        w.a.talk = trace;
        w.a.name = "client";
        if let Peer::Far(c, ..) = &mut w.b { c.talk = trace; c.name = "server" }
        for l in [&mut w.up, &mut w.down] { l.down_from = w.plan.break_from; l.down_to = w.plan.break_from + w.plan.break_for }
        w
    }

    fn post(&mut self, at: u64, p: Vec<u8>, to_b: bool) {
        self.seq += 1;
        self.packets.insert(self.seq, p);
        self.events.push(Reverse((at, self.seq, to_b)));
    }

    fn from_a(&mut self, mut p: Vec<u8>) {
        plainer(&mut p, self.plan.plain);
        let shown = self.trace.show(self.t, ">", &p);
        let mut v = vec![];
        let (lost, full) = (self.up.lost, self.up.full);
        let back = self.up.send(self.t, p, &mut self.rng, &mut v);
        if shown { if self.up.lost > lost { println!("                 lost") } if self.up.full > full { println!("                 queue full") } }
        for (at, p) in v { self.post(at, p, true) }
        if let Some(p) = back { let at = self.t + 1000; self.post(at, p, false) }
    }
    fn from_b(&mut self, mut p: Vec<u8>) -> Result<(), String> {
        plainer(&mut p, self.plan.plain);
        if let Peer::Far(_, pairs, _) = &mut self.b {
            if let Some((h, _, _, 6)) = ends(&p) {
                let (s, d) = (u16be(&p, h), u16be(&p, h + 2));
                if let Some((k, _)) = pairs.iter().find(|(k, v)| k.0 == d && **v == s) { let port = k.1; set16(&mut p, h, port, h + 16) }
            }
        }
        let shown = self.trace.show(self.t, "<", &p);
        let mut v = vec![];
        let (lost, full) = (self.down.lost, self.down.full);
        let back = self.down.send(self.t, p, &mut self.rng, &mut v);
        if shown { if self.down.lost > lost { println!("                 lost") } if self.down.full > full { println!("                 queue full") } }
        for (at, p) in v { self.post(at, p, false) }
        if let Some(p) = back { let at = self.t + 1000; self.post(at, p, true) }
        Ok(())
    }

    // The client gave up its call and calls from another port: the server takes that
    // as well, and forgets the first. The answer to a call that is out of date would be
    // refused: it gets none.
    fn moved(&mut self, p: &[u8]) -> bool {
        let Some(g) = tcp(p) else { return true };
        let i = g.dport.wrapping_sub(PORT) as usize;
        if g.flags & (SYN | ACK | RST) != SYN || i >= self.opened || !fine(p) { return true }
        let Some(n) = crate::verify::nums(&self.a.f, self.a.apps[i].c) else { return true };
        if n.me != g.sport { return false }
        let was = self.called.insert(g.dport, g.sport);
        if was.is_none_or(|s| s == g.sport) { return true }
        self.moves += 1;
        let now = self.a.now(self.t);
        match &mut self.b {
            Peer::Far(c, _, scripts) => {
                scripts.remove(&g.dport);
                let id = self.plan.scripts[i].id;
                if let Some(k) = c.apps.iter().position(|a| a.s.id == id) { c.forget(k, now) }
            }
            Peer::Smol(s) => s.listen_again(i, g.dport, self.plan.scripts[i].clone(), self.plan.buffers, self.plan.buffers, self.plan.ack_delay),
        }
        true
    }

    // A packet reaches the server.
    fn to_b(&mut self, mut p: Vec<u8>) -> Result<(), String> {
        let t = self.t;
        if !self.moved(&p) { return Ok(()) }
        match &mut self.b {
            Peer::Smol(s) => s.dev.inn.push_back(p),
            Peer::Far(c, pairs, scripts) => {
                let now = c.now(t);
                if let Some((h, src, _, 6)) = ends(&p) {
                    if p.len() < h + 20 { c.f.input(&p, now); return Ok(()) }
                    let (s, d) = (u16be(&p, h), u16be(&p, h + 2));
                    let six = h == 40;
                    if !pairs.contains_key(&(s, d)) && p[h + 13] & (SYN | ACK | RST) == SYN && scripts.get(&d).is_none() && fine(&p) {
                        // far.kry only opens; the peer opens towards the one that
                        // calls it, its own SYN is thrown away, and the two cross
                        let mut from: Addr = client(six);
                        if six { from.copy_from_slice(src) } else { from[12..].copy_from_slice(src) }
                        let i = (d.wrapping_sub(PORT)) as usize;
                        if i < self.plan.scripts.len() && from == client(six) {
                            c.open(&from, s, self.plan.scripts[i].clone(), true, t)?;
                            let g = loop {
                                let q = c.f.output(now).ok_or("no SYN from the peer")?;
                                match tcp(&q) { Some(g) if g.flags == SYN && g.dport == s => break g, _ => self.spill.push(q) }
                            };
                            pairs.insert((s, d), g.sport);
                            scripts.insert(d, s);
                        }
                    }
                    if let Some(own) = pairs.get(&(s, d)) { let own = *own; set16(&mut p, h + 2, own, h + 16) }
                } else if let Some((h, _, _, 1 | 58)) = ends(&p) {
                    let q = h + 8 + if h == 20 { 20 } else { 40 };
                    if p.len() >= q + 4 && (p[h] == 3 || p[h] == 2) {
                        let (d, s) = (u16be(&p, q), u16be(&p, q + 2));
                        if let Some(own) = pairs.get(&(s, d)) { let own = *own; set16(&mut p, q, own, h + 2) }
                    }
                }
                c.f.input(&p, now);
            }
        }
        Ok(())
    }

    // RFC 5961: he must not end a connection, nor put bytes into it.
    fn stranger(&mut self) {
        let six = self.plan.six;
        let r = &mut self.rng;
        let live: Vec<i64> = self.a.apps.iter().filter(|a| !a.closed).map(|a| a.c).collect();
        if live.is_empty() { return }
        let Some(n) = crate::verify::nums(&self.a.f, r.pick(&live)) else { return };
        let flags = r.pick(&[RST, RST | ACK, SYN, SYN | ACK, ACK, ACK | FIN, ACK | PSH]);
        // sometimes he knows about where we are
        let seq = if r.chance(0.5) && n.state == 3 { (n.rbase + n.rx) as u32 ^ r.range(1, 1 << 20) as u32 } else { r.u() as u32 };
        // Never near our numbers by luck: a wrong one is answered with a reset that
        // carries it (RFC 9293), and in the window of the other side that would count.
        let near = (n.sbase + n.una) as u32;
        let ack = loop { let a = r.u() as u32; if a.wrapping_sub(near.wrapping_sub(1 << 26)) > 1 << 27 { break a } };
        let size = if r.chance(0.5) { 0 } else { r.range(1, 1200) as usize };
        let p = tcp_packet(&server(six), &client(six), &T { sport: n.port, dport: n.me, seq, ack, flags, win: r.u() as u16, opts: vec![], data: vec![0xEE; size] });
        let now = self.a.now(self.t);
        self.trace.show(self.t, "  x", &p);
        self.a.f.input(&p, now);
    }

    fn b_wake(&self) -> u64 { match &self.b { Peer::Far(c, ..) => c.wake, Peer::Smol(s) => s.wake } }
    fn run_b(&mut self) -> Result<(), String> {
        let mut out = vec![];
        match &mut self.b {
            Peer::Far(c, ..) => c.run(self.t, &mut self.rng, &mut out)?,
            Peer::Smol(s) => s.run(self.t, &mut self.rng, &mut out)?,
        }
        for p in out { self.from_b(p)? }
        Ok(())
    }
    fn run_a(&mut self) -> Result<(), String> {
        let mut out = vec![];
        self.a.run(self.t, &mut self.rng, &mut out)?;
        for p in out { self.from_a(p) }
        Ok(())
    }

    pub fn next_time(&self) -> u64 {
        let mut n = self.events.peek().map(|Reverse(e)| e.0).unwrap_or(u64::MAX).min(self.a.wake).min(self.b_wake());
        if self.opened < self.plan.scripts.len() { n = n.min(self.plan.scripts[self.opened].start) }
        n.max(self.t)
    }

    pub fn step(&mut self) -> Result<(), String> {
        self.steps += 1;
        self.t = self.next_time();
        let t = self.t;
        let (mut a, mut b) = (self.a.wake <= t, self.b_wake() <= t);
        while self.opened < self.plan.scripts.len() && self.plan.scripts[self.opened].start <= t {
            let s = self.plan.scripts[self.opened].clone();
            self.a.open(&server(self.plan.six), PORT + self.opened as u16, s, false, t)?;
            self.opened += 1;
            a = true;
        }
        let now = self.a.now(t);
        while let Some(Reverse((at, k, to_b))) = self.events.peek().copied() {
            if at > t { break }
            self.events.pop();
            let p = self.packets.remove(&k).unwrap();
            if to_b { self.trace.show(t, "  >", &p); self.to_b(p)?; b = true } else { self.trace.show(t, "  <", &p); self.a.f.input(&p, now); a = true }
        }
        for p in std::mem::take(&mut self.spill) { self.from_b(p)? }
        if self.plan.blind > 0.0 && self.rng.chance(self.plan.blind) { self.stranger(); a = true }
        if a { self.run_a()? }
        if b { self.run_b()? }
        Ok(())
    }

    pub fn b_got(&self) -> u64 { match &self.b { Peer::Far(c, ..) => c.apps.first().map(|a| a.got).unwrap_or(0), Peer::Smol(s) => s.apps[0].got } }
    pub fn b_all(&self) -> Vec<u64> { match &self.b { Peer::Far(c, ..) => c.apps.iter().map(|a| a.got).collect(), Peer::Smol(s) => s.apps.iter().map(|a| a.got).collect() } }
    pub fn b_longest(&self) -> u64 { match &self.b { Peer::Far(c, ..) => c.apps.first().map(|a| a.longest).unwrap_or(0), Peer::Smol(s) => s.apps[0].longest } }
    // Sent again, timeouts of the side that sends.
    pub fn count_sender(&self, up: bool) -> (i64, i64) {
        if up { return (self.a.f.count(3), self.a.f.count(5)) }
        match &self.b { Peer::Far(c, ..) => (c.f.count(3), c.f.count(5)), _ => (0, 0) }
    }
    pub fn show_sender(&self, up: bool) -> String {
        if up { return self.a.f.show(self.a.apps[0].c) }
        match &self.b { Peer::Far(c, ..) => c.apps.first().map(|a| c.f.show(a.c)).unwrap_or_default(), _ => String::new() }
    }
    pub fn show_taker(&self, up: bool) -> String {
        if !up { return self.a.f.show_in(self.a.apps[0].c) }
        match &self.b { Peer::Far(c, ..) => c.apps.first().map(|a| c.f.show_in(a.c)).unwrap_or_default(), _ => String::new() }
    }
    pub fn drop_all(self) { self.a.f.free(); if let Peer::Far(c, ..) = self.b { c.f.free() } }

    pub fn apps_done(&self) -> bool {
        self.opened == self.plan.scripts.len() && self.a.apps.iter().all(|a| a.closed)
            && match &self.b { Peer::Far(c, ..) => c.apps.iter().all(|a| a.closed), 
                // a reset that got lost, or a call that was taken back
                Peer::Smol(s) => s.apps.iter().zip(&self.a.apps).all(|(a, b)| a.done || (b.closed && self.a.f.count(0) == 0 && (!a.opened || matches!(a.s.end_a, End::Break(_) | End::Drop(_))))) }
    }

    // Runs until everything is over, then checks that nothing is left.
    pub fn finish(mut self) -> Result<Done, String> {
        while !self.apps_done() {
            self.step()?;
            if self.t > self.plan.limit {
                let l: Vec<String> = self.a.apps.iter().filter(|a| !a.closed).map(|a| format!("{}: state {} got {}/{} sent {}/{}", a.s.id, a.state, a.got, a.to_get(), a.sent, a.to_send())).take(5).collect();
                let m: Vec<String> = match &self.b {
                    Peer::Far(c, ..) => c.apps.iter().filter(|a| !a.closed).map(|a| format!("{}: state {} got {}/{} sent {}/{}", a.s.id, a.state, a.got, a.to_get(), a.sent, a.to_send())).take(5).collect(),
                    Peer::Smol(s) => s.apps.iter().filter(|a| !a.done).map(|a| format!("{}: got {}/{} sent {}/{} {:?}", a.s.id, a.got, a.s.up, a.sent, a.s.down, s.sockets.get::<smoltcp::socket::tcp::Socket>(a.h).state())).take(5).collect(),
                };
                return Err(format!("not over after {} s; client {l:?}; server {m:?}", self.t / 1_000_000));
            }
        }
        let over = self.t;
        let time = self.t;
        // the tables empty themselves
        let until = self.t + 150_000_000;
        while self.a.f.count(0) > 0 || !self.apps_done() || !self.events.is_empty() || matches!(&self.b, Peer::Far(c, ..) if c.f.count(0) > 0) {
            self.step()?;
            if self.t > until { return Err(format!("still {} connections 150 s after all was closed", self.a.f.count(0))) }
        }
        let gone = self.t - time;
        self.judge()?;
        if self.a.f.count(2) != self.base_mem { return Err(format!("memory in use {} at the end, {} at the start", self.a.f.count(2), self.base_mem)) }
        let d = Done {
            time: over, gone, steps: self.steps, again: self.a.f.count(3), timeouts: self.a.f.count(5), wrong: self.a.f.count(7), peak: mem().peak,
            up: (self.up.sent, self.up.lost, self.up.full, self.up.most), down: (self.down.sent, self.down.lost, self.down.full, self.down.most),
            again_b: if let Peer::Far(c, ..) = &self.b { c.f.count(3) } else { 0 }, timeouts_b: if let Peer::Far(c, ..) = &self.b { c.f.count(5) } else { 0 }, wrong_b: if let Peer::Far(c, ..) = &self.b { c.f.count(7) } else { 0 },
            longest: self.a.apps.iter().map(|a| a.longest).max().unwrap_or(0), bytes_up: self.up.bytes, bytes_down: self.down.bytes,
            due: self.a.f.due(self.a.now(self.t)), moves: self.moves,
        };
        if d.due != 1000 { return Err(format!("empty, but far_due says {}", d.due)) }
        self.a.f.free();
        if let Peer::Far(c, ..) = self.b { c.f.free() }
        if mem().live() != 0 { return Err(format!("{} blocks never given back", mem().live())) }
        Ok(d)
    }

    fn lossy(&self) -> bool { self.up.lost + self.up.full + self.down.lost + self.down.full > 0 || self.plan.up.bad + self.plan.down.bad > 0.0 }
    // Did both ends get what they had to?
    fn judge(&self) -> Result<(), String> {
        for (i, s) in self.plan.scripts.iter().enumerate() {
            let a = &self.a.apps[i];
            let breaks = matches!(s.end_a, End::Break(_)) || matches!(s.end_b, End::Break(_));
            let drops = matches!(s.end_a, End::Drop(_)) || matches!(s.end_b, End::Drop(_));
            // The last acknowledgement of all can get lost, and who sent it is gone
            // when the other asks again: a reset, but nothing is missing.
            // Nobody answered for half a minute: that is said, not waited out.
            if self.plan.break_for > 14_000_000 && a.opened_at == 0 && a.why == 3 { continue }
            let late = |state: i64, why: i64| state == 5 && (why == 4 || why == 3) && self.lossy();
            if !breaks && !drops && a.state != 4 && !(a.got == s.down && a.sent == s.up && late(a.state, a.why)) { return Err(format!("connection {i} ended in state {} why {} after {}/{} bytes", a.state, a.why, a.got, a.to_get())) }
            let (got_b, state_b) = match &self.b {
                Peer::Far(c, _, _) => { match c.apps.iter().find(|a| a.s.id == s.id) { 

                    Some(b) => (b.got, if b.got == s.up && b.sent == s.down && late(b.state, b.why) { 4 } else { b.state }), None => (0, 0) } }
                Peer::Smol(m) => (m.apps[i].got, 4),
            };
            if !breaks && !drops && (got_b != s.up || state_b != 4) { return Err(format!("connection {i}: the server got {got_b} of {} and is in state {state_b}", s.up)) }
            if let End::Drop(k) = s.end_a { if got_b < k.min(s.up) && self.plan.break_for == 0 && !matches!(s.end_b, End::Break(_)) && !(self.plan.smol && s.speed_b > 0) { return Err(format!("connection {i}: closed after {k} bytes, the server got only {got_b}")) } }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Done {
    pub time: u64, pub gone: u64, pub steps: u64, pub again: i64, pub timeouts: i64, pub wrong: i64, pub peak: usize,
    pub up: (u64, u64, u64, u64), pub down: (u64, u64, u64, u64), pub again_b: i64, pub timeouts_b: i64, pub wrong_b: i64, pub longest: u64, pub bytes_up: u64, pub bytes_down: u64, pub due: i64, pub moves: u64,
}
