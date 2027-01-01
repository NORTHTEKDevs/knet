// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// A peer that means harm: packets of every kind into every state, most of them
// close to what would be right, for it knows all our numbers. far.kry must not
// trap, touch foreign memory, lose count, grow or go round for ever.
use crate::far::{v4, v6, Addr, Far};
use crate::net::*;
use crate::rt::mem;
use crate::sim::{client, server};
use crate::verify::{self, Nums};

// from this step on everything is looked at after each packet, and printed
pub static CLOSE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
pub struct Sum { pub packets: u64, pub out: u64, pub opened: u64, pub got: u64, pub work_in: u64, pub work_out: u64, pub peak: usize, pub segs: i64, pub holes: i64, pub ends: [u64; 6] }

struct Me { f: Far, t: i64, r: Rng, conns: Vec<(i64, Addr)>, flows: Vec<i64>, last: Vec<Vec<u8>>, base: usize, sum: Sum, steps: u64, mtu: usize, known: Vec<(Addr, u16, u16)>, holds: Vec<(i64, i64, usize)>, rude: f64, kind: f64, holey: bool, close: bool, was: Vec<String> }

fn near(r: &mut Rng, a: i64, b: i64) -> i64 {
    // between them, at them, just beside them
    match r.below(8) { 0 => a, 1 => b, 2 => a + r.range(0, 3) as i64 - 1, 3 => b + r.range(0, 3) as i64 - 1, 4 => a - r.below(5000) as i64, 5 => b + r.below(5000) as i64, _ => a + r.below((b - a).max(0) as u64 + 1) as i64 }
}

impl Me {
    fn options(&mut self, n: &Nums, syn: bool) -> Vec<u8> {
        let r = &mut self.r;
        let mut o = vec![];
        if syn {
            if r.chance(0.9) { o.extend_from_slice(&[2, 4]); let m = r.pick(&[0u16, 1, 88, 536, 1220, 1380, 1460, 9000, 65535]); o.extend_from_slice(&m.to_be_bytes()) }
            if r.chance(0.8) { o.extend_from_slice(&[4, 2]) }
            if r.chance(0.8) { o.extend_from_slice(&[3, 3, r.pick(&[0, 1, 7, 8, 14, 15, 255])]) }
        } else if r.chance(0.6) {
            let k = r.range(1, 4);
            o.extend_from_slice(&[5, (2 + 8 * k) as u8]);
            for _ in 0..k {
                let a = near(r, n.una, n.nxt);
                let b = if r.chance(0.8) { a + r.below(20_000) as i64 } else { near(r, n.una, n.top) };
                for x in [a, b] { o.extend_from_slice(&((n.sbase + x) as u32).to_be_bytes()) }
            }
        }
        if r.chance(0.05) { for _ in 0..r.below(12) { let b = r.u() as u8; o.push(b) } }
        if r.chance(0.02) && !o.is_empty() { let i = r.below(o.len() as u64) as usize; o[i] = r.u() as u8 }
        o.truncate(40);
        o
    }
    // For a connection of ours, by one who sees everything.
    fn close_to_right(&mut self) -> Option<Vec<u8>> {
        if self.conns.is_empty() { return None }
        let (c, to) = self.conns[self.r.below(self.conns.len() as u64) as usize];
        let n = verify::nums(&self.f, c)?;
        self.sum.segs = self.sum.segs.max(n.segs);
        self.sum.holes = self.sum.holes.max(n.holes);
        let first = n.state <= 2;
        let r = &mut self.r;
        let mut flags = if r.chance(self.rude) { match r.below(10) { 0 => RST, 1 => RST | ACK, 2 => SYN, 3 => SYN | ACK, 4 => 0, 5 => r.u() as u8, _ => ACK | FIN } } else { ACK };
        if r.chance(0.3) { flags |= PSH }
        if first && r.chance(0.6) { flags = SYN | ACK }
        let mut seq = if r.chance(0.55) { n.rx } else { near(r, n.rx, n.edge) };
        if first { seq = -1 }
        // some confirm in order and quickly, so that much gets under way
        let mut ack = if r.chance(self.kind) { (n.una + r.range(1, 3000) as i64).min(n.nxt) } else { match r.below(4) { 0 => n.una, 1 => n.nxt, _ => near(r, n.una, n.nxt) } };
        if first { ack = 0 }
        if r.chance(0.03) { seq = r.u() as i64 & 0xffffffff }
        if r.chance(0.03) { ack = r.u() as i64 & 0xffffffff }
        if r.chance(0.01) { ack = n.una - n.wndmax - r.below(3) as i64 }
        if r.chance(0.01) { seq += 1 << 31 }
        if n.state == 1 && r.chance(0.9) { seq = r.u() as i64 & 0xffffffff }
        if self.holey && !first && r.chance(0.9) {
            // thousands of single bytes with holes between them
            let seq = n.rx + 1 + r.below(5000) as i64 * 2;
            return Some(tcp_packet(&to, &client(to[..10] != [0; 10]), &T { sport: n.port, dport: n.me, seq: (n.rbase + seq) as u32, ack: (n.sbase + n.una) as u32, flags: ACK, win: 65535, opts: vec![], data: vec![1; r.range(1, 2) as usize] }));
        }
        let size = match r.below(6) { 0 | 1 => 0, 2 => r.range(1, 8), 3 => r.wide(1, 9000), _ => 1380 } as usize;
        let win = if r.chance(self.kind) { 65535 } else { r.pick(&[0u16, 0, 1, 7, 100, 1000, 8192, 65535, 65535]) };
        let mut data = vec![0; size];
        if r.chance(0.5) { data.fill(r.u() as u8) }
        let o = self.options(&n, flags & SYN != 0);
        let rbase = if n.state == 1 { 0 } else { n.rbase };
        Some(tcp_packet(&to, &client(to[..10] != [0; 10]), &T { sport: n.port, dport: n.me, seq: (rbase + seq) as u32, ack: (n.sbase + ack) as u32, flags, win, opts: o, data }))
    }
    fn hurt(&mut self, mut p: Vec<u8>) -> Vec<u8> {
        let r = &mut self.r;
        for _ in 0..r.range(1, 4) {
            if p.is_empty() { break }
            let i = if r.chance(0.7) { r.below(p.len().min(80) as u64) } else { r.below(p.len() as u64) } as usize;
            p[i] = if r.chance(0.5) { r.u() as u8 } else { p[i] ^ (1 << r.below(8)) };
        }
        if r.chance(0.2) { let n = r.below(p.len() as u64 + 1) as usize; p.truncate(n) }
        if r.chance(0.05) { for _ in 0..r.below(64) { let b = r.u() as u8; p.push(b) } }
        // most of them with sums that are right again
        if r.chance(0.8) && p.len() >= 20 && p[0] >> 4 == 4 {
            let h = (p[0] & 15) as usize * 4;
            if h >= 20 && h <= p.len() {
                if r.chance(0.8) { let n = p.len() as u16; p[2..4].copy_from_slice(&n.to_be_bytes()) }
                p[10] = 0;
                p[11] = 0;
                let s = !(sum16(&p[..h]));
                p[10..12].copy_from_slice(&s.to_be_bytes());
            }
        }
        if r.chance(0.8) {
            if let Some((_, _, _, k)) = ends(&p) { match k { 6 => seal(&mut p, 16), 17 => seal(&mut p, 6), 58 => seal(&mut p, 2), 1 => icmp_sum(&mut p), _ => {} } }
        }
        p
    }
    fn anything(&mut self) -> Vec<u8> {
        let six = self.r.chance(0.5);
        let r = &mut self.r;
        let n = r.wide(1, 1500) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| r.u() as u8).collect();
        if r.chance(0.3) { return b }
        let proto = r.pick(&[6u8, 17, 1, 58, 44, 0, 43, 60, 255]);
        // chains of headers that point beyond the end
        if six && r.chance(0.5) { for i in (0..b.len().min(400)).step_by(8) { b[i] = r.pick(&[0u8, 43, 60, 44, 6, 17]); if i + 1 < b.len() { b[i + 1] = r.below(3) as u8 } } }
        packet(&server(six), &client(six), proto, &b)
    }
    fn router(&mut self) -> Option<Vec<u8>> {
        if self.last.is_empty() { return None }
        let i = self.r.below(self.last.len() as u64) as usize;
        let p = self.last[i].clone();
        let six = p[0] >> 4 == 6;
        let r = &mut self.r;
        let size = r.pick(&[0u32, 1, 67, 68, 500, 552, 576, 1000, 1280, 1300, 1400, 9000, 65535, u32::MAX]);
        let (kind, code) = if six { (r.range(0, 5) as u8, r.range(0, 5) as u8) } else { (r.pick(&[3u8, 3, 3, 11, 5, 4, 0]), r.pick(&[4u8, 4, 4, 0, 1, 3, 13])) };
        icmp(&p, None, kind, code, size)
    }
    fn dgram(&mut self) -> Option<Vec<u8>> {
        if self.known.is_empty() { return None }
        let i = self.r.below(self.known.len() as u64) as usize;
        let (a, port, me) = self.known[i];
        let r = &mut self.r;
        let n = r.wide(1, 3000) as usize - 1;
        Some(udp_packet(&a, if r.chance(0.9) { port } else { r.u() as u16 }, &client(a[..10] != [0; 10]), me, &vec![7; n]))
    }
    fn give(&mut self, p: &[u8]) {
        let w = mem().work;
        if self.close { if let Some(g) = tcp(p) { let c = self.conns.iter().find(|c| verify::nums(&self.f, c.0).is_some_and(|n| n.me == g.dport)); println!("in {} {:?} {:?}", c.map(|c| c.0 & 4095).unwrap_or(0), c.and_then(|c| verify::nums(&self.f, c.0)).map(|n| (n.rx, n.edge, (g.seq as i64 - n.rbase) as i32, g.len, g.flags)), g.data_at) } else { println!("in other {}", p.len()) } }
        self.f.input(p, self.t);
        if self.close {
            let l: Vec<String> = (1..=40).map(|i| verify::dump(&self.f, i)).collect();
            if let Err(e) = verify::all(&self.f, self.base) { for (a, b) in l.iter().zip(&self.was) { if a != b { println!("before {b}\nafter  {a}") } } panic!("{e}") }
            self.was = l;
        }
        self.sum.work_in = self.sum.work_in.max(mem().work - w);
        self.sum.packets += 1;
    }
    fn packets(&mut self) {
        let p = match self.r.below(20) {
            0 => Some(self.anything()),
            1 => self.router(),
            2 => self.dgram(),
            3 => { let i = self.r.below(self.last.len().max(1) as u64) as usize; self.last.get(i).cloned() }
            _ => self.close_to_right(),
        };
        let Some(mut p) = p else { return };
        if self.r.chance(0.1) { p = self.hurt(p) }
        if self.r.chance(0.04) && ends(&p).is_some() && p.len() > 60 && !(p[0] >> 4 == 4 && p[0] & 15 != 5) {
            // in fragments: twice, in any order, some not at all, some cut differently
            let m = self.r.pick(&[68usize, 100, 576, 1000]).max(if p[0] >> 4 == 6 { 100 } else { 0 });
            let id = self.r.below(3) as u32;
            let mut v = cut(&p, m, id);
            if self.r.chance(0.2) { let w = cut(&p, m + 24, id); v.extend(w) }
            for _ in 0..v.len() { let (i, j) = (self.r.below(v.len() as u64) as usize, self.r.below(v.len() as u64) as usize); v.swap(i, j) }
            if self.r.chance(0.3) { v.pop(); }
            for q in v { let q = if self.r.chance(0.05) { self.hurt(q) } else { q }; self.give(&q) }
            return;
        }
        self.give(&p);
        if self.r.chance(0.1) { self.give(&p) }
    }
    fn caller(&mut self) -> Result<(), String> {
        let t = self.t;
        let k = self.r.below(16);
        if self.close { println!("caller {k}") }
        if k == 0 && self.conns.len() < 40 {
            let six = self.r.chance(0.4);
            let mut to = server(six);
            to[15] = to[15].wrapping_add(self.r.below(4) as u8);
            let c = self.f.tcp(&to, 440 + self.r.below(5) as u16, t);
            if c > 0 { self.conns.push((c, to)); self.sum.opened += 1 } else if c == 0 { return Err("the table is full".into()) }
            return Ok(());
        }
        if k == 1 && self.flows.len() < 5 { let u = self.f.udp(); if u > 0 { self.flows.push(u) } return Ok(()) }
        if k == 2 {
            if self.flows.is_empty() { return Ok(()) }
            let i = self.r.below(self.flows.len() as u64) as usize;
            let u = self.flows[i];
            match self.r.below(8) {
                0 => { self.f.udp_close(u); self.flows.swap_remove(i); }
                1..=3 => { while self.f.udp_next(u).is_some() { self.f.udp_take(u) } }
                _ => {
                    let a = if self.r.chance(0.5) { server(false) } else { server(true) };
                    let n = self.r.wide(1, 20_000) as usize;
                    self.f.udp_send(u, &a, 53 + self.r.below(400) as u16, &vec![1; n], t);
                }
            }
            return Ok(());
        }
        if self.conns.is_empty() { return Ok(()) }
        let i = self.r.below(self.conns.len() as u64) as usize;
        let c = self.conns[i].0;
        match k {
            3..=5 => {
                let n = self.r.wide(1, 3_000_000) as usize;
                let mut at = 0;
                while at < n {
                    if self.holds.iter().any(|h| h.0 == c) { break }
                    let Some((p, k)) = self.f.room(c) else { break };
                    mem().range(p, k, "write");
                    if self.r.chance(0.05) { self.holds.push((c, p, k)); break }
                    let k = if self.r.chance(0.2) { self.r.below(k as u64 + 1) as usize } else { k.min(n - at) };
                    self.f.put(c, k, t);
                    at += k.max(1);
                }
            }
            6..=9 => {
                while let Some((p, n)) = self.f.ready(c) {
                    mem().range(p, n, "read");
                    self.sum.got += n as u64;
                    if self.r.chance(0.1) { break }
                    let k = if self.r.chance(0.2) { self.r.below(n as u64 + 1) as usize } else { n };
                    self.f.take(c, k, t);
                }
            }
            10 => self.f.take(c, self.r.below(100_000) as usize, t),
            11 if self.r.chance(0.3) => self.f.finish(c, t),
            12 if self.r.chance(0.3) => { self.sum.ends[self.f.state(c) as usize] += 1; self.f.close(c, t); self.conns.swap_remove(i); self.holds.retain(|h| h.0 != c) }
            13 => {
                // a place that was kept: still ours, whatever came meanwhile
                if let Some(j) = self.holds.iter().position(|h| h.0 == c) { let (_, p, k) = self.holds.swap_remove(j); mem().range(p, k, "write"); self.f.put(c, self.r.below(k as u64 + 1) as usize, t) }
            }
            14 if self.r.chance(0.02) => {
                let m = self.r.pick(&[576usize, 1280, 1300, 1420]).min(self.mtu);
                let a = if self.r.chance(0.3) { v4(10, 7, 0, self.r.range(2, 3) as u8) } else { client(false) };
                let b = if self.r.chance(0.3) { v6(self.r.range(2, 3) as u8) } else { client(true) };
                self.f.net(Some(a), Some(b), m);
                if self.r.chance(0.7) { self.f.net(Some(client(false)), Some(client(true)), self.mtu) }
            }
            _ => { let s = self.f.state(c); if s == 5 && self.f.why(c) == 0 { return Err("broken, but why?".into()) } }
        }
        Ok(())
    }
    fn round(&mut self) -> Result<(), String> {
        let mut n = 0;
        loop {
            let w = mem().work;
            let p = self.f.output(self.t);
            self.sum.work_out = self.sum.work_out.max(mem().work - w);
            let Some(p) = p else { break };
            n += 1;
            if n > 60_000 { return Err("far_output has no end".into()) }
            if self.r.chance(0.2) || self.last.len() < 4 {
                if let Some((h, _, d, 17)) = ends(&p) { if p.len() > h + 8 {
                    let mut a = server(h == 40);
                    if h == 40 { a.copy_from_slice(d) } else { a[12..].copy_from_slice(d) }
                    if self.known.len() < 100 { self.known.push((a, u16be(&p, h + 2), u16be(&p, h))) }
                } }
                if self.last.len() > 50 { let i = self.r.below(50) as usize; self.last[i] = p } else { self.last.push(p) }
            }
        }
        self.sum.out += n;
        loop { let c = self.f.changed(); if c == 0 { break } n += 1; if n > 100_000 { return Err("far_changed has no end".into()) } }
        if self.f.due(self.t) == 0 { return Err("nothing goes out, but it is due at once".into()) }
        self.sum.peak = self.sum.peak.max(self.f.count(2) as usize);
        Ok(())
    }
}
fn sum16(b: &[u8]) -> u16 { crate::rt::sum(b) as u16 }
fn icmp_sum(p: &mut [u8]) {
    let h = (p[0] & 15) as usize * 4;
    if p.len() < h + 4 { return }
    p[h + 2] = 0;
    p[h + 3] = 0;
    let s = !(crate::rt::sum(&p[h..]) as u16);
    p[h + 2..h + 4].copy_from_slice(&s.to_be_bytes());
}

pub fn run(seed: u64, steps: u64) -> Result<Sum, String> {
    mem().reset(seed);
    let mut r = Rng(seed.wrapping_mul(0x2545F4914F6CDD1D) ^ 0xBAD);
    let mtu = r.pick(&[576usize, 1280, 1420, 1500, 9000]);
    let f = Far::new(Some(client(false)), Some(client(true)), mtu);
    let mut m = Me {
        f, t: 1_000_000 + r.below(1 << 40) as i64, r, conns: vec![], flows: vec![], last: vec![], base: mem().used, steps, mtu, known: vec![], holds: vec![], rude: 0.0, kind: 0.0, holey: false, close: false, was: vec![],
        sum: Sum { packets: 0, out: 0, opened: 0, got: 0, work_in: 0, work_out: 0, peak: 0, segs: 0, holes: 0, ends: [0; 6] },
    };
    let busy = m.r.range(1, 20);
    m.rude = m.r.pick(&[0.0, 0.001, 0.01, 0.2]);
    m.kind = m.r.pick(&[0.0, 0.5, 0.9, 0.98]);
    m.holey = m.r.chance(0.15);
    if m.r.chance(0.1) { mem().fail_share = m.r.wide(1000, 500_000) }
    for i in 0..m.steps {
        m.close = i >= CLOSE.load(std::sync::atomic::Ordering::Relaxed);
        for _ in 0..m.r.range(0, busy) { m.packets() }
        if m.r.chance(0.6) { m.caller()? }
        m.t += match m.r.below(1000) { 0 => m.r.range(5000, 200_000), 1..=9 => m.r.below(5000), 10..=199 => m.r.below(300), 200..=499 => m.r.below(10), _ => 0 } as i64;
        m.round()?;
        if i % 61 == 0 || i >= CLOSE.load(std::sync::atomic::Ordering::Relaxed) { verify::all(&m.f, m.base).map_err(|e| format!("step {i}: {e}"))? }
    }
    verify::all(&m.f, m.base)?;
    // Everything closed: in the end nothing is left, whatever they do.
    mem().fail_share = 0;
    for (c, _) in std::mem::take(&mut m.conns) { m.f.close(c, m.t) }
    for u in std::mem::take(&mut m.flows) { m.f.udp_close(u) }
    let end = m.t + 200_000;
    while m.t < end && m.f.count(0) > 0 {
        m.round()?;
        if m.r.chance(0.3) { let p = m.anything(); m.give(&p) }
        m.round()?;
        m.t += m.f.due(m.t);
    }
    m.round()?;
    if m.f.count(0) != 0 || m.f.count(2) != 0 { return Err(format!("{} connections and {} bytes left 200 s after the close", m.f.count(0), m.f.count(2))) }
    verify::all(&m.f, m.base)?;
    m.f.free();
    if mem().live() != 0 { return Err(format!("{} blocks never given back", mem().live())) }
    Ok(m.sum)
}

// fuzz <first> <how many> <steps> <threads>
pub fn many(from: u64, count: u64, steps: u64, threads: u64) -> i32 {
    std::panic::set_hook(Box::new(|_| {}));
    let next = std::sync::atomic::AtomicU64::new(from);
    let all = std::sync::Mutex::new((0u64, Sum { packets: 0, out: 0, opened: 0, got: 0, work_in: 0, work_out: 0, peak: 0, segs: 0, holes: 0, ends: [0; 6] }));
    let begin = std::time::Instant::now();
    std::thread::scope(|s| for _ in 0..threads { s.spawn(|| loop {
        let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if k >= from + count { break }
        let r = std::panic::catch_unwind(|| run(k, steps)).unwrap_or_else(|e| Err(format!("panic: {}", crate::said(e))));
        let mut a = all.lock().unwrap();
        match r {
            Ok(x) => {
                let s = &mut a.1;
                s.packets += x.packets; s.out += x.out; s.opened += x.opened; s.got += x.got;
                s.work_in = s.work_in.max(x.work_in); s.work_out = s.work_out.max(x.work_out); s.peak = s.peak.max(x.peak); s.segs = s.segs.max(x.segs); s.holes = s.holes.max(x.holes);
                for i in 0..6 { s.ends[i] += x.ends[i] }
            }
            Err(e) => { println!("seed {k}: {e}"); a.0 += 1 }
        }
    }); });
    let a = all.lock().unwrap();
    let s = &a.1;
    println!("at most {} segments under way, {} holes", s.segs, s.holes);
    println!("closed in state opening {} open {} ended there {} both ended {} broken {}; most work for one packet in {} accesses, for one out {}", s.ends[1], s.ends[2], s.ends[3], s.ends[4], s.ends[5], s.work_in, s.work_out);
    println!("{} of {count} right; {} packets in, {} out, {} connections, {} MB taken, at most {} MB of buffers; {:.1} s", count - a.0, s.packets, s.out, s.opened, s.got >> 20, s.peak >> 20, begin.elapsed().as_secs_f64());
    (a.0 > 0) as i32
}
